"""
Live simulation engine behind the dashboard.

Two ns-3 bridge servers run the SAME scenario with the same random run:
  * "undefended": every router Allows, fast tier off
  * "shield":     the trained QMIX agents decide every 100 ms, fast tier on
so the operator sees, side by side, what the attack does with and without
SHIELD.  Every decision of a mitigating router (and of the router the
operator selected) is explained by SHAP in a background thread.
"""
import json
import os
import queue
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "agents"))
sys.path.insert(0, os.path.join(ROOT, "explainability"))

import torch  # noqa: E402
from shap_explainer import ACTIONS, FEATURES, ShapExplainer  # noqa: E402
from tcp_env_client import TCPEnvClient  # noqa: E402

torch.set_num_threads(2)

BIN = os.environ.get("BIN", os.path.expanduser(
    "~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-optimized"))
CKPT = os.path.join(ROOT, "agents", "ckpt_v3", "checkpoint_final.pt")

# NSFNET as built by sim/ns3/nsfnet-topology.h (a, b, capacity Mbps, delay ms)
EDGES = [(0, 1, 500, 3.9), (0, 2, 1000, 2.1), (0, 3, 500, 3.5), (1, 2, 155, 5.7),
         (1, 7, 100, 10.0), (2, 5, 155, 7.1), (3, 4, 1000, 2.1), (3, 10, 100, 8.6),
         (4, 5, 500, 3.9), (4, 6, 500, 2.8), (5, 8, 500, 4.2), (5, 12, 155, 7.1),
         (6, 7, 1000, 2.4), (7, 9, 1000, 2.4), (8, 9, 500, 3.2), (9, 11, 1000, 1.7),
         (9, 13, 1000, 1.7), (10, 11, 500, 2.8), (10, 13, 500, 3.5), (11, 12, 1000, 1.7),
         (12, 13, 1000, 1.0)]
POS = {0: (70, 250), 1: (185, 95), 2: (200, 410), 3: (330, 240), 4: (430, 340),
       5: (380, 470), 6: (520, 200), 7: (430, 70), 8: (610, 420), 9: (690, 150),
       10: (600, 300), 11: (795, 265), 12: (850, 440), 13: (950, 320)}
FLAVORS = {0: "UDP flood", 1: "TCP SYN flood", 2: "ICMP flood"}
WARMUP_S = 3.0      # fast-tier baselines are learned during 0.5-2.9 s


class Sim:
    """One ns-3 bridge server process + its client."""

    def __init__(self, name, port, run):
        self.name, self.port = name, port
        self.log = os.path.join(HERE, f"sim_{name}.log")
        env = dict(os.environ, SHIELD_RUN=str(run))
        self.proc = subprocess.Popen([BIN, "--port", str(port)], env=env,
                                     stdout=open(self.log, "w"), stderr=subprocess.STDOUT)
        for _ in range(120):
            time.sleep(0.25)
            if "listening on port" in open(self.log).read():
                break
        else:
            self.proc.kill()
            raise RuntimeError(f"ns-3 server {name} did not start on port {port} (see {self.log})")
        self.env = TCPEnvClient("localhost", port)

    def stop(self):
        # kill first: the step thread may be blocked on this socket
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass


class Engine:
    def __init__(self, run=21, ports=(9601, 9602)):
        self.explainer = ShapExplainer(CKPT)
        self.sims = {"undefended": Sim("undefended", ports[0], run),
                     "shield": Sim("shield", ports[1], run)}
        self.pool = ThreadPoolExecutor(2)
        self.lock = threading.Lock()
        self.subscribers = []
        self.pending = None            # scenario requested by the operator
        self.speed = 1.0
        self.selected = 0              # router whose SHAP is always computed
        self.shap_jobs = {}            # router -> latest request (older ones dropped)
        self.shap_cv = threading.Condition()
        self.last_shap = {}
        self.scenario = None
        threading.Thread(target=self._loop, daemon=True).start()
        threading.Thread(target=self._shap_worker, daemon=True).start()

    # ---------------------------------------------------------------- API
    def config(self):
        return dict(nodes=[dict(id=i, x=POS[i][0], y=POS[i][1]) for i in range(14)],
                    edges=[dict(a=a, b=b, mbps=m, delay=d) for a, b, m, d in EDGES],
                    actions=ACTIONS, features=[f[1] for f in FEATURES], flavors=FLAVORS)

    def launch(self, p):
        entry, target = int(p["entry"]), int(p["target"])
        if entry == target or not (0 <= entry < 14 and 0 <= target < 14):
            raise ValueError("entry and target must be two different routers 0-13")
        flavor = int(p["flavor"])
        if flavor not in FLAVORS:
            raise ValueError("attack type must be 0 (UDP), 1 (TCP SYN) or 2 (ICMP)")
        inten = min(1.0, max(0.1, float(p["intensity"]) / 100.0))
        dur = min(15.0, max(2.0, float(p["duration"])))
        flash = bool(p.get("flash"))
        pattern = int(p.get("pattern", 0))
        if pattern not in (0, 1, 2):
            raise ValueError("attack pattern must be 0 (constant), 1 (pulsing) or 2 (ramp-up)")
        sc = dict(attack=1, entry=entry, target=target, flavor=flavor, intensity=inten,
                  attack_pattern=pattern,
                  attack_start=WARMUP_S + 0.5, attack_duration=dur,
                  flash=1 if flash else 0, steps=int((WARMUP_S + 0.5 + dur + 3.5) * 10))
        if flash:
            sc.update(flash_start=WARMUP_S + 1.0, flash_duration=min(dur, 5.0))
        with self.lock:
            self.pending = sc

    def flash_only(self, p):
        target = int(p["target"])
        with self.lock:
            self.pending = dict(attack=0, flash=1, target=target, flash_start=WARMUP_S + 1.0,
                                flash_duration=5.0, steps=int((WARMUP_S + 1 + 5 + 3) * 10))

    def reset(self):
        with self.lock:
            self.pending = dict(attack=0, flash=0, steps=600)

    def set_speed(self, s):
        self.speed = min(8.0, max(0.25, float(s)))

    def select(self, r):
        self.selected = int(r) % 14
        with self.lock:
            last = self.last_shap.get(self.selected)
        if last:
            self._publish("shap", last)

    def subscribe(self):
        q = queue.Queue(maxsize=200)
        self.subscribers.append(q)
        return q

    def unsubscribe(self, q):
        if q in self.subscribers:
            self.subscribers.remove(q)

    def shutdown(self):
        for s in self.sims.values():
            s.stop()

    # ---------------------------------------------------------- internals
    def _publish(self, kind, data):
        msg = f"event: {kind}\ndata: {json.dumps(data)}\n\n"
        for q in list(self.subscribers):
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass

    def _reset_both(self, sc):
        futs = {k: self.pool.submit(s.env.reset, [sc.get("flavor", 0)],
                                    fast_tier=1 if k == "shield" else 0, trace=1, **sc)
                for k, s in self.sims.items()}
        return {k: f.result() for k, f in futs.items()}

    def _loop(self):
        sc = dict(attack=0, flash=0, steps=600)
        while True:
            with self.lock:
                if self.pending:
                    sc, self.pending = self.pending, None
            self.scenario = sc
            obs = self._reset_both(sc)
            self._publish("episode", dict(scenario=sc, flavor_name=FLAVORS.get(sc.get("flavor", 0)),
                                          warmup=WARMUP_S))
            cum = {k: dict(ls=0, ld=0, as_=0, ad=0, am=0, lm=0) for k in self.sims}
            step, done = 0, False
            while not done:
                t0 = time.time()
                with self.lock:
                    if self.pending:
                        break
                q = self.explainer.q_values(obs["shield"])
                act = q.argmax(1).tolist()
                futs = {"undefended": self.pool.submit(self.sims["undefended"].env.step, [0] * 14),
                        "shield": self.pool.submit(self.sims["shield"].env.step, act)}
                res = {k: f.result() for k, f in futs.items()}
                # SHAP requests: every mitigating router + the selected router
                with self.shap_cv:
                    for r in range(14):
                        if act[r] != 0 or r == self.selected:
                            self.shap_jobs[r] = (time.time(), step, r, obs["shield"][r].copy(), act[r])
                    self.shap_cv.notify()
                frame = dict(step=step, actions=act, q=np.round(q, 3).tolist(), sims={})
                for k, (o, rew, d, info) in res.items():
                    c = cum[k]
                    c["ls"] += info["legit_sent"]; c["ld"] += info["legit_deliv"]
                    c["as_"] += info["attack_sent"]; c["ad"] += info["attack_deliv"]
                    c["am"] += info["attack_mitigated"]; c["lm"] += info["legit_mitigated"]
                    links = {}
                    for kind in ("legit_links", "attack_links"):
                        for key, n in info.get(kind, {}).items():
                            a, b = map(int, key.split("-"))
                            e = links.setdefault(f"{min(a, b)}-{max(a, b)}", [0, 0])
                            e[0 if kind == "legit_links" else 1] += n
                    frame["sims"][k] = dict(
                        t=info["t"], reward=rew,
                        legit_mbps=info["legit_deliv"] * 8 / 0.1 / 1e6,
                        legit_sent_mbps=info["legit_sent"] * 8 / 0.1 / 1e6,
                        attack_pps=info["attack_deliv"] * 10, attack_sent_pps=info["attack_sent"] * 10,
                        legit_frac=info["legit_frac"], victim_load=info["victim_load"],
                        queue=info["queue"], delay_ms=info["legit_delay_ms"],
                        fast_tier=info["fast_tier_engaged"],
                        reroute=info.get("reroute_routers", []), next_hops=info.get("next_hops", []),
                        attack_active=info["attack_active"], flash_active=info["flash_active"],
                        links=links,
                        cum=dict(legit=c["ld"] / c["ls"] if c["ls"] else 1.0,
                                 attack_reach=c["ad"] / c["as_"] if c["as_"] else 0.0,
                                 detection=c["am"] / c["as_"] if c["as_"] else 0.0,
                                 fpr=c["lm"] / c["ls"] if c["ls"] else 0.0))
                    if d:
                        frame["sims"][k]["summary"] = info.get("episode")
                    obs[k] = o
                    done = done or d
                frame["obs"] = np.round(obs["shield"], 3).tolist()
                self._publish("step", frame)
                step += 1
                dt = 0.1 / self.speed - (time.time() - t0)
                if dt > 0:
                    time.sleep(dt)
            else:
                # episode finished normally -> continue with normal traffic
                with self.lock:
                    if not self.pending:
                        self.pending = dict(attack=0, flash=0, steps=600)

    def _shap_worker(self):
        while True:
            with self.shap_cv:
                while not self.shap_jobs:
                    self.shap_cv.wait()
                # selected router first, then the rest
                r = self.selected if self.selected in self.shap_jobs else next(iter(self.shap_jobs))
                t_req, step, r, o, a = self.shap_jobs.pop(r)
            e = self.explainer.explain(o, a)
            e.update(router=r, step=step, obs=np.round(o, 3).tolist(),
                     lag_ms=(time.time() - t_req) * 1000.0,
                     text=f"Router {r} " + ShapExplainer.describe(e))
            with self.lock:
                self.last_shap[r] = e
            self._publish("shap", e)
