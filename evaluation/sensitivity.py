#!/usr/bin/env python3
"""
Sensitivity analysis (proposal 4.14).  One parameter varied at a time, the
others at their defaults; every episode has an attack and no flash crowd.

  link capacity   : all NSFNET links x0.5, x1 (100 Mbps - 1 Gbps), x2
  attack intensity: 10, 25, 50, 75, 100 % of the last-hop link capacity
  attack type     : UDP flood, TCP SYN flood, ICMP flood
  background load : steady legit traffic x0.5, x1, x2

Policies: none, threshold (rule-based) and QMIX, paired (same SHIELD_RUN).

    cd ~/SHIELD/evaluation && ../naveenvirtual/bin/python sensitivity.py
Writes results/sensitivity.csv and results/sensitivity.txt (overwritten).
"""
import argparse
import os

import numpy as np

from common import RESULTS, mean_metric, run_parallel, write_csv

POLICIES = ["none", "threshold", "qmix"]

SETTINGS = (
    [("link capacity", f"x{s}", {"SHIELD_LINK_SCALE": s}, {}) for s in (0.5, 1, 2)]
    + [("attack intensity", f"{int(i * 100)}%", {}, {"intensity": i}) for i in (0.1, 0.25, 0.5, 0.75, 1.0)]
    + [("attack type", n, {}, {"flavor": f}) for f, n in ((0, "UDP"), (1, "TCP SYN"), (2, "ICMP"))]
    + [("background load", f"x{s}", {"SHIELD_BG_LOAD": s}, {}) for s in (0.5, 1, 2)]
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=10)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    jobs = []
    for k, (factor, level, env, scen) in enumerate(SETTINGS):
        for p in POLICIES:
            jobs.append(dict(name=f"sens{k}", policy=p,
                             env=dict(SHIELD_RUN=args.seed, **env), episodes=args.episodes,
                             flavors=[0, 1, 2],
                             scenario=dict(steps=200, attack=1, flash=0, **scen)))
    rows = run_parallel(jobs, args.workers, base_port=9400)
    for r in rows:
        k = int(r["job"][4:])
        r["factor"], r["level"] = SETTINGS[k][0], SETTINGS[k][1]
    rows.sort(key=lambda r: (int(r["job"][4:]), POLICIES.index(r["policy"]), r["episode"]))
    write_csv(rows, os.path.join(RESULTS, "sensitivity.csv"))

    out = [f"Sensitivity analysis: {args.episodes} attack episodes per setting and policy "
           f"(SHIELD_RUN={args.seed}, paired).", ""]
    cols = [("reward", "reward"), ("detection_rate", "detect"), ("false_positive_rate", "FPR"),
            ("survival", "surv"), ("attack_reached", "atkReach")]
    last = None
    for k, (factor, level, _, _) in enumerate(SETTINGS):
        if factor != last:
            out.append(f"--- {factor} ---")
            out.append(f"{'level':10s} {'policy':10s}" + "".join(f"{c:>10s}" for _, c in cols))
            last = factor
        for p in POLICIES:
            rs = [r for r in rows if r["job"] == f"sens{k}" and r["policy"] == p]
            vals = [np.mean([r["reward"] for r in rs])] + [mean_metric(rs, m) for m, _ in cols[1:]]
            out.append(f"{level:10s} {p:10s}" + f"{vals[0]:10.1f}" + "".join(f"{v:10.3f}" for v in vals[1:]))
        out.append("")
    text = "\n".join(out)
    print("\n" + text)
    with open(os.path.join(RESULTS, "sensitivity.txt"), "w") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
