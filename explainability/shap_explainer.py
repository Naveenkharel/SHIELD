"""
SHAP explanations for the SHIELD router agents (proposal 4.12).

Every router runs the same trained QMIX Q-network on its own 12-feature
observation.  For a decision "router r chose action a" we explain the
Q-value Q(o_r, a): how much each observation feature pushed it up or down
compared with normal network behaviour.

Method: SHapley values with an interventional background of 50 normal
observations, the quantity KernelSHAP (Lundberg & Lee, 2017) estimates.
The network has only 12 inputs, so instead of KernelSHAP's sampled
approximation we evaluate all 2^12 = 4096 feature coalitions exactly:

    v(S)  = mean_b  Q( x_S , b_{not S} )[a]          (b = background rows)
    phi_i = sum_{S not containing i} |S|!(n-|S|-1)!/n! * (v(S+i) - v(S))

The attributions add up exactly:  sum_i phi_i = Q(x)[a] - mean_b Q(b)[a].
One explanation takes a few milliseconds, far under the proposal's 2 s.
"""
import itertools
import math
import os
import sys
import time

import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "agents"))
from q_network import QNetwork  # noqa: E402

FEATURES = [
    ("queue", "Queue occupancy"),
    ("q_growth", "Queue growth rate"),
    ("arrival", "Packet arrival rate"),
    ("severity", "Suspicious load toward target"),
    ("hhi", "Flow concentration (HHI)"),
    ("anomaly", "Anomaly z-score"),
    ("nh_queue", "Queue on link to target"),
    ("nh_util", "Utilisation of link to target"),
    ("detour", "Detour capacity ratio"),
    ("nbr_queue", "Max neighbour queue"),
    ("rr_active", "Own reroute active"),
    ("hops", "Hops to target"),
]
ACTIONS = ["Allow", "RateLimit", "Throttle", "Drop", "Reroute"]
DEFAULT_CKPT = os.path.join(HERE, "..", "agents", "ckpt_v3", "checkpoint_final.pt")
DEFAULT_BACKGROUND = os.path.join(HERE, "background.npy")


def _coalition_tables(n):
    """All 2^n masks, plus for every feature i the indices of S and S+{i}
    (S not containing i) and the Shapley weight of S."""
    masks = np.array(list(itertools.product([0, 1], repeat=n)), dtype=bool)[:, ::-1]
    index = {tuple(m): k for k, m in enumerate(masks)}
    with_i, without_i, weight = [], [], []
    fact = [math.factorial(k) for k in range(n + 1)]
    for i in range(n):
        wi, wo, ww = [], [], []
        for k, m in enumerate(masks):
            if m[i]:
                continue
            s = int(m.sum())
            m2 = m.copy()
            m2[i] = True
            wo.append(k)
            wi.append(index[tuple(m2)])
            ww.append(fact[s] * fact[n - s - 1] / fact[n])
        with_i.append(wi)
        without_i.append(wo)
        weight.append(ww)
    return (torch.tensor(masks.copy()), torch.tensor(with_i), torch.tensor(without_i),
            torch.tensor(weight, dtype=torch.float32))


class ShapExplainer:
    def __init__(self, ckpt=DEFAULT_CKPT, background=DEFAULT_BACKGROUND, n_background=50):
        ck = torch.load(ckpt, map_location="cpu", weights_only=False)
        self.net = QNetwork(12, 5)
        self.net.load_state_dict(ck["q_network_state_dict"])
        self.net.eval()
        bg = np.load(background) if isinstance(background, str) else np.asarray(background)
        if len(bg) > n_background:
            bg = bg[np.random.default_rng(0).choice(len(bg), n_background, replace=False)]
        self.bg = torch.tensor(bg, dtype=torch.float32)                 # (B, 12)
        self.masks, self.with_i, self.without_i, self.weight = _coalition_tables(12)
        with torch.no_grad():
            self.base_q = self.net(self.bg).mean(0)                     # (5,)

    def q_values(self, obs):
        with torch.no_grad():
            return self.net(torch.tensor(np.asarray(obs), dtype=torch.float32)).numpy()

    def explain(self, obs, action=None):
        """obs: one router's (scaled) 12-feature observation.
        Returns dict(action, q, base, phi[12], share[12], latency_ms)."""
        t0 = time.perf_counter()
        x = torch.tensor(np.asarray(obs), dtype=torch.float32)
        with torch.no_grad():
            q = self.net(x)
            a = int(q.argmax()) if action is None else int(action)
            # (4096, B, 12): feature from x where the mask is on, else background
            z = torch.where(self.masks[:, None, :], x[None, None, :], self.bg[None, :, :])
            v = self.net(z.reshape(-1, 12))[:, a].reshape(len(self.masks), -1).mean(1)  # (4096,)
            phi = ((v[self.with_i] - v[self.without_i]) * self.weight).sum(1)          # (12,)
        phi = phi.numpy()
        tot = np.abs(phi).sum()
        return dict(action=a, action_name=ACTIONS[a], q=float(q[a]), base=float(self.base_q[a]),
                    phi=phi.tolist(), share=(np.abs(phi) / tot if tot > 0 else phi * 0).tolist(),
                    latency_ms=(time.perf_counter() - t0) * 1000.0)

    @staticmethod
    def describe(exp, top=3):
        """One-line operator explanation, as in proposal 4.12."""
        order = np.argsort(-np.abs(exp["phi"]))[:top]
        parts = [f"{FEATURES[i][1]} {'raised' if exp['phi'][i] > 0 else 'lowered'} it "
                 f"({exp['share'][i]:.0%})" for i in order]
        return f"chose {exp['action_name']} because: " + "; ".join(parts)
