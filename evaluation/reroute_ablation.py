#!/usr/bin/env python3
"""
Reroute ablation: does the trained QMIX policy use Reroute beneficially?

  A  qmix           trained policy, all 5 actions
  B  qmix_noreroute same network, Reroute masked out (best of actions 0-3)
  C  qmix_forced    trained policy, plus Reroute forced at every router whose
                    own link to the target is saturated and has a wider detour
                    (obs[7] > 0.9 and obs[8] > 0.5) and that carries no
                    attack (obs[3] < 0.05) -- a hand-written congestion rule
  -  none           Allow everywhere (reference)

Every policy runs against a FRESH server started with the same SHIELD_RUN,
so all policies see identical scenarios (checked at the end).

Packet-level evidence: the server is asked for a per-step trace
(reset {"trace": 1}): the accepted Reroute routers, the next hop toward the
target in force, and the packets actually sent over every router-router link
that step.  For every step a router's Reroute was in force we add up packets
it sent on its NORMAL next-hop link versus on its DETOUR link.

Usage (from ~/SHIELD/evaluation, no other server on the port):
  BIN=~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-optimized \
  ../naveenvirtual/bin/python reroute_ablation.py --ckpt ../agents/ckpt_v3/checkpoint_final.pt
Writes (overwriting) results/reroute_ablation.csv and results/reroute_ablation.txt
"""
import argparse
import csv
import os
import subprocess
import time

import numpy as np

from eval import load_qmix_policy
from tcp_env_client import TCPEnvClient

N_AGENTS = 14


def forced_rule(obs):
    o = np.asarray(obs)
    return [i for i in range(N_AGENTS)
            if o[i, 7] > 0.9 and o[i, 8] > 0.5 and o[i, 3] < 0.05 and o[i, 11] > 0]


def make_policies(ckpt):
    qmix = load_qmix_policy(ckpt)
    qmix_nr = load_qmix_policy(ckpt, allowed_override=[0, 1, 2, 3])

    def forced(obs):
        a = list(qmix(obs))
        for r in forced_rule(obs):
            a[r] = 4
        return a

    return {
        "qmix": qmix,
        "qmix_noreroute": qmix_nr,
        "qmix_forced": forced,
        "none": lambda obs: [0] * N_AGENTS,
    }


def link_get(d, a, b):
    return d.get(f"{a}-{b}", 0)


def run_episode(env, policy, flavors, scenario):
    obs = env.reset(flavors=flavors, trace=1, **scenario)
    normal_nh = None
    total = 0.0
    n_rr = 0                       # router-steps with Reroute in force
    pk = dict(lg_normal=0, lg_detour=0, at_normal=0, at_detour=0)
    rr_routers = set()
    flash_sent = flash_deliv = 0
    while True:
        actions = policy(obs)
        obs, r, done, info = env.step(actions)
        total += r
        nh = info.get("next_hops", [])
        if normal_nh is None:
            # first step: nothing has been rerouted yet unless step 0 asked;
            # the manager's global tree is the normal one, so take it from a
            # step without accepted reroutes
            if not info.get("reroute_routers"):
                normal_nh = list(nh)
        for rr in info.get("reroute_routers", []):
            if normal_nh is None or nh[rr] == normal_nh[rr]:
                continue
            n_rr += 1
            rr_routers.add(rr)
            L, A = info["legit_links"], info["attack_links"]
            pk["lg_normal"] += link_get(L, rr, normal_nh[rr])
            pk["lg_detour"] += link_get(L, rr, nh[rr])
            pk["at_normal"] += link_get(A, rr, normal_nh[rr])
            pk["at_detour"] += link_get(A, rr, nh[rr])
        if info.get("flash_active"):
            flash_sent += info["legit_sent"]
            flash_deliv += info["legit_deliv"]
        if done:
            break
    s = info["episode"]
    return dict(
        reward=total, entry=s["entry"], target=s["target"], flavor=s["flavor"],
        attack=int(s["attack"]), flash=int(s["flash"]), intensity=s["intensity"],
        survival=s["survival"], attack_reached=s["attack_reached"],
        fpr=s["false_positive_rate"], legit=s["legit_delivered"],
        flash_legit=(flash_deliv / flash_sent) if flash_sent else float("nan"),
        reroute_router_steps=n_rr, reroute_routers=" ".join(map(str, sorted(rr_routers))),
        **pk)


def start_server(bin_path, port, run, log):
    env = dict(os.environ, SHIELD_RUN=str(run))
    f = open(log, "w")
    p = subprocess.Popen([bin_path, "--port", str(port)], stdout=f, stderr=subprocess.STDOUT, env=env)
    for _ in range(80):
        time.sleep(0.25)
        if "listening on port" in open(log).read():
            return p
    p.kill()
    raise SystemExit(f"server did not start (port {port} busy?) -- see {log}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ckpt", default="../agents/ckpt_v3/checkpoint_final.pt")
    ap.add_argument("--bin", default=os.environ.get("BIN"))
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--run", type=int, default=int(os.environ.get("SHIELD_RUN", 1)))
    ap.add_argument("--episodes", type=int, default=30)
    ap.add_argument("--flavors", type=int, nargs="+", default=[0, 1])
    ap.add_argument("--sets", nargs="+", default=["mixed", "flash"],
                    help="mixed: normal eval mix; flash: every episode has a flash crowd")
    args = ap.parse_args()
    if not args.bin:
        raise SystemExit("set BIN or --bin to the tcp_bridge_server binary")
    os.makedirs("results", exist_ok=True)

    sets = {"mixed": dict(p_attack=0.85, p_flash=0.25),
            "flash": dict(p_attack=0.5, p_flash=1.0)}
    policies = make_policies(args.ckpt)
    rows = []
    for set_name in args.sets:
        for name, pol in policies.items():
            log = f"results/ablation_{set_name}_{name}.server.log"
            srv = start_server(args.bin, args.port, args.run, log)
            try:
                env = TCPEnvClient("localhost", args.port)
                for ep in range(args.episodes):
                    res = run_episode(env, pol, args.flavors, sets[set_name])
                    res.update(set=set_name, policy=name, episode=ep + 1)
                    rows.append(res)
                    print(f"[{set_name}/{name}] ep {ep + 1}: R={res['reward']:.1f} "
                          f"rr_steps={res['reroute_router_steps']}", flush=True)
                env.close()
            finally:
                srv.kill()
                srv.wait()
                time.sleep(1)

    cols = ["set", "policy", "episode", "entry", "target", "flavor", "attack", "flash",
            "intensity", "reward", "survival", "attack_reached", "fpr", "legit",
            "flash_legit", "reroute_router_steps", "reroute_routers",
            "lg_normal", "lg_detour", "at_normal", "at_detour"]
    with open("results/reroute_ablation.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in cols})

    out = []
    for set_name in args.sets:
        R = {p: [r for r in rows if r["set"] == set_name and r["policy"] == p] for p in policies}
        keys = [(r["entry"], r["target"], r["flavor"], r["attack"], r["flash"]) for r in R["qmix"]]
        paired = all(keys == [(r["entry"], r["target"], r["flavor"], r["attack"], r["flash"])
                          for r in R[p]] for p in policies)
        out.append(f"=== set: {set_name} ({args.episodes} episodes, SHIELD_RUN={args.run}) "
                   f"paired scenarios: {'OK' if paired else 'MISMATCH'} ===")
        out.append(f"{'policy':16s} {'reward':>14s} {'surv(atk)':>9s} {'atkReach':>8s} "
                   f"{'flashLegit':>10s} {'fpr':>6s} {'RR rtr-steps':>12s}")
        for p, rs in R.items():
            rew = np.array([r["reward"] for r in rs])
            surv = [r["survival"] for r in rs if r["attack"]]
            reach = [r["attack_reached"] for r in rs if r["attack"]]
            fl = [r["flash_legit"] for r in rs if r["flash"] and not np.isnan(r["flash_legit"])]
            out.append(f"{p:16s} {rew.mean():7.1f} +/-{rew.std(ddof=1) / np.sqrt(len(rew)):4.1f} "
                       f"{np.mean(surv) if surv else float('nan'):9.3f} "
                       f"{np.mean(reach) if reach else float('nan'):8.3f} "
                       f"{np.mean(fl) if fl else float('nan'):10.3f} "
                       f"{np.mean([r['fpr'] for r in rs]):6.3f} "
                       f"{sum(r['reroute_router_steps'] for r in rs):12d}")
        for a, b in [("qmix", "qmix_noreroute"), ("qmix_forced", "qmix"), ("qmix", "none")]:
            d = np.array([x["reward"] for x in R[a]]) - np.array([x["reward"] for x in R[b]])
            sd = d.std(ddof=1)
            t = d.mean() / (sd / np.sqrt(len(d))) if sd > 0 else float("nan")
            out.append(f"  {a} - {b}: {d.mean():+.2f} per episode (paired t={t:.2f}), "
                       f"better {np.sum(d > 0)}, equal {np.sum(d == 0)}, worse {np.sum(d < 0)}")
        # episodes where QMIX actually rerouted
        idx = [i for i, r in enumerate(R["qmix"]) if r["reroute_router_steps"] > 0]
        if idx:
            d = [R["qmix"][i]["reward"] - R["qmix_noreroute"][i]["reward"] for i in idx]
            fl = [(R["qmix"][i]["flash_legit"], R["qmix_noreroute"][i]["flash_legit"]) for i in idx
                  if R["qmix"][i]["flash"]]
            out.append(f"  QMIX rerouted in {len(idx)} episodes; there A-B reward = {np.mean(d):+.2f} "
                       f"(better in {sum(x > 0 for x in d)}/{len(d)})")
            if fl:
                out.append(f"    flash legit delivery in those episodes: with reroute "
                           f"{np.nanmean([a for a, _ in fl]):.3f} vs masked {np.nanmean([b for _, b in fl]):.3f}")
        for p in ("qmix", "qmix_forced"):
            tot = {k: sum(r[k] for r in R[p]) for k in ("lg_normal", "lg_detour", "at_normal", "at_detour")}
            out.append(f"  packet trace [{p}] while a router's Reroute was in force: legit-to-target "
                       f"packets on normal link {tot['lg_normal']}, on detour link {tot['lg_detour']}; "
                       f"attack on normal {tot['at_normal']}, on detour {tot['at_detour']}")
        out.append("")
    text = "\n".join(out)
    print("\n" + text)
    with open("results/reroute_ablation.txt", "w") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
