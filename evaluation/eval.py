#!/usr/bin/env python3
"""
Evaluate the SHIELD QMIX policy against baselines on the TCP bridge sim.

IMPORTANT (paired scenarios):
  The simulator draws a new random scenario (entry, target, attack type,
  intensity, timing) every episode, and the draw sequence is a function of
  the *server process*, not of the policy.  If you evaluate several policies
  on ONE running server, each policy sees DIFFERENT scenarios and the
  comparison is mostly noise.  To compare policies fairly, evaluate each
  policy against a FRESH server started with the same SHIELD_RUN.
  run_eval.sh does exactly that.  Verify afterwards with:
      diff <(grep '^\\[Scenario\\]' a.server.log) <(grep '^\\[Scenario\\]' b.server.log)

Usage (from ~/SHIELD/evaluation), server already running on --port:
    python3 eval.py --only qmix --ckpt ../agents/ckpt_v3/checkpoint_final.pt \
                    --flavors 0 1 --episodes 30 --out eval_qmix.csv
    python3 eval.py --only none --flavors 2 --episodes 30 --out eval_none.csv

Policies for --only (comma separated, default = all that apply):
    none       all routers Allow                (no defense)
    random     uniformly random actions
    drop       all routers Drop                 (worst-case over-reaction)
    ratelimit  all routers Rate-limit 50%       (static defense)
    threshold  hand-written rule (simple non-learning baseline): if the
               router's anomaly z-score feature is high, Throttle when its
               traffic is concentrated in few flows (HHI >= 0.5), Reroute
               when its queue is congested, else Allow
    qmix       trained greedy policy (needs --ckpt)
"""
import argparse
import csv

import numpy as np

import os
import sys

# Agent code (environment client, QMIX networks) lives in ../agents.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agents"))

from tcp_env_client import TCPEnvClient

N_AGENTS = 14
N_ACTIONS = 5
OBS_DIM = 12
ACTION_NAMES = ["Allow", "RateLimit", "Throttle", "Drop", "Reroute"]

# Rule-based baseline (label-free, uses only the agent's own observation):
#   obs[5] = traffic z-score vs the router's own baseline (0.3 = 3 sigma)
#   obs[4] = HHI flow concentration (1 = a single flow dominates)
#   obs[0] = queue occupancy
# anomaly + one dominant flow   -> Throttle (looks like a flood)
# anomaly + many flows + queue  -> Reroute  (congestion, e.g. flash crowd)
Z_ANOMALY = 0.3
HHI_DOMINANT = 0.5
QUEUE_CONGESTED = 0.5


# ---------------------------------------------------------------- baselines
def policy_none(obs):
    return [0] * N_AGENTS


def policy_random(obs):
    return list(np.random.randint(0, N_ACTIONS, N_AGENTS))


def policy_all_drop(obs):
    return [3] * N_AGENTS


def policy_ratelimit(obs):
    return [1] * N_AGENTS


def policy_threshold(obs):
    acts = []
    for i in range(N_AGENTS):
        z, hhi, q = obs[i][5], obs[i][4], obs[i][0]
        if z < Z_ANOMALY:
            acts.append(0)
        elif hhi >= HHI_DOMINANT:
            acts.append(2)
        elif q >= QUEUE_CONGESTED:
            acts.append(4)
        else:
            acts.append(0)
    return acts


# ------------------------------------------------------------ trained policy
def load_qmix_policy(ckpt_path, allowed_override=None):
    """Greedy (epsilon=0) QMIX policy.  Uses the same QMIXTrainer as train.py."""
    import torch
    from qmix_trainer import QMIXTrainer

    ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=False)

    # Checkpoints written by the new train.py record the action set they were
    # trained with.  Older checkpoints did not: they used all 5 actions.
    allowed = allowed_override or ckpt.get("allowed_actions") or list(range(N_ACTIONS))
    print(f"QMIX policy using allowed actions: {allowed}")

    trainer = QMIXTrainer(
        n_agents=N_AGENTS,
        obs_dim=OBS_DIM,
        n_actions=N_ACTIONS,
        state_dim=N_AGENTS * OBS_DIM,
        device="cpu",
        allowed_actions=allowed,
    )
    trainer.q_network.load_state_dict(ckpt["q_network_state_dict"])
    trainer.q_network.eval()

    def policy(obs):
        return trainer.select_actions_for_all_agents(obs, epsilon=0.0)

    return policy


# ------------------------------------------------------------------ rollout
METRICS = ["detection_rate", "false_positive_rate", "survival", "legit_delivered",
           "attack_reached", "legit_delay_ms", "mttd_fast_ms", "mtt_marl_ms"]


def run_episode(env, policy, flavors, scenario):
    obs = env.reset(flavors=flavors, **scenario)
    total, steps = 0.0, 0
    counts = np.zeros(N_ACTIONS, dtype=int)
    info = {}
    while True:
        actions = policy(obs)
        for a in actions:
            counts[int(a)] += 1
        obs, reward, done, info = env.step(actions)
        total += reward
        steps += 1
        if done:
            break
    return total, steps, counts, info.get("episode", {})


def evaluate(env, name, policy, episodes, flavors, writer, scenario):
    totals, all_counts = [], np.zeros(N_ACTIONS, dtype=int)
    metrics = {m: [] for m in METRICS}
    for ep in range(episodes):
        total, steps, counts, summ = run_episode(env, policy, flavors, scenario)
        totals.append(total)
        all_counts += counts
        for m in METRICS:
            v = summ.get(m)
            # -1 = "never happened" for the time metrics
            if v is not None and not (m.startswith("mtt") and v < 0):
                if m == "survival" and not summ.get("attack"):
                    continue
                metrics[m].append(v)
        writer.writerow([name, ep + 1, f"{total:.3f}", steps] + counts.tolist()
                        + [int(summ.get("attack", 0)), int(summ.get("flash", 0)), summ.get("flavor", "")]
                        + [summ.get(m, "") for m in METRICS])
        print(f"  [{name}] episode {ep + 1}/{episodes}: reward={total:.2f}", flush=True)
    frac = all_counts / all_counts.sum()
    mean = float(np.mean(totals))
    sem = float(np.std(totals, ddof=1) / np.sqrt(len(totals))) if len(totals) > 1 else 0.0
    print(f"\n=== {name} ({episodes} episodes) ===")
    print(f"mean reward : {mean:8.2f} +/- {sem:.2f} (s.e.m.)  "
          f"(std {np.std(totals):.2f}, min {np.min(totals):.2f}, max {np.max(totals):.2f})")
    print("action mix  : " + ", ".join(
        f"{n}={f:.1%}" for n, f in zip(ACTION_NAMES, frac)))
    print("metrics     : " + ", ".join(
        f"{m}={np.mean(v):.4g}" if v else f"{m}=n/a" for m, v in metrics.items()))
    return mean


ALL_POLICIES = ["none", "random", "drop", "ratelimit", "threshold", "qmix"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--episodes", type=int, default=30)
    p.add_argument("--ckpt", default=None, help="trained checkpoint (needed for 'qmix')")
    p.add_argument("--only", default=None,
                   help="comma-separated subset of: " + ",".join(ALL_POLICIES))
    p.add_argument("--allowed_actions", type=int, nargs="+", default=None,
                   help="override the action set stored in the checkpoint")
    p.add_argument("--flavors", type=int, nargs="+", default=[0, 1, 2],
                   help="0=UDP, 1=TCP SYN, 2=ICMP. Use [0 1] for trained flavors, "
                        "[2] for the ICMP generalization test.")
    p.add_argument("--out", default="eval_results.csv")
    p.add_argument("--steps", type=int, default=200)
    p.add_argument("--p_attack", type=float, default=0.85)
    p.add_argument("--p_flash", type=float, default=0.25)
    args = p.parse_args()

    wanted = args.only.split(",") if args.only else \
        [n for n in ALL_POLICIES if n != "qmix" or args.ckpt]
    for n in wanted:
        if n not in ALL_POLICIES:
            p.error(f"unknown policy '{n}'")
    if "qmix" in wanted and not args.ckpt:
        p.error("policy 'qmix' needs --ckpt")

    table = {
        "none": policy_none, "random": policy_random, "drop": policy_all_drop,
        "ratelimit": policy_ratelimit, "threshold": policy_threshold,
    }
    if "qmix" in wanted:
        table["qmix"] = load_qmix_policy(args.ckpt, args.allowed_actions)

    print(f"Flavors: {args.flavors}  (0=UDP, 1=TCP SYN, 2=ICMP)")
    env = TCPEnvClient(host=args.host, port=args.port)

    summary = {}
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["policy", "episode", "total_reward", "steps"] + ACTION_NAMES
                   + ["attack", "flash", "flavor"] + METRICS)
        scenario = dict(steps=args.steps, p_attack=args.p_attack, p_flash=args.p_flash)
        for name in wanted:
            summary[name] = evaluate(env, name, table[name], args.episodes,
                                     args.flavors, w, scenario)
    env.close()

    print("\n=== Summary (mean episode reward) ===")
    for name, m in summary.items():
        print(f"{name:12s} {m:8.2f}")
    print(f"\nPer-episode results saved to {args.out}")


if __name__ == "__main__":
    main()