"""Summarise results/<tag>_<policy>.csv files into one table.

    python summarize_eval.py trained icmp_heldout   # writes results/summary.txt
"""
import csv
import os
import sys

import numpy as np

ACTIONS = ["Allow", "RateLimit", "Throttle", "Drop", "Reroute"]
POLICIES = ["none", "threshold", "ratelimit", "drop", "random", "qmix"]


def num(r, k):
    try:
        return float(r[k])
    except (KeyError, ValueError):
        return np.nan


def summarize(tag, out):
    out.append(f"\n=== {tag} ===")
    out.append(f"{'policy':10s} {'n':>3s} {'reward':>15s} {'surv(atk)':>9s} {'legit':>6s} "
               f"{'legit(flash)':>12s} {'atkReach':>8s} {'det':>6s} {'fpr':>6s} {'delay':>6s}  action mix")
    for p in POLICIES:
        path = f"results/{tag}_{p}.csv"
        if not os.path.exists(path):
            continue
        rs = list(csv.DictReader(open(path)))
        if not rs:
            continue
        R = np.array([num(r, "total_reward") for r in rs])
        atk = [r for r in rs if r.get("attack") == "1"]
        fl = [r for r in rs if r.get("flash") == "1"]
        m = lambda xs, k: np.nanmean([num(r, k) for r in xs]) if xs else np.nan
        mix = np.nansum([[num(r, a) for a in ACTIONS] for r in rs], axis=0)
        mix = mix / mix.sum()
        sem = R.std(ddof=1) / np.sqrt(len(R)) if len(R) > 1 else 0.0
        out.append(f"{p:10s} {len(rs):3d} {R.mean():8.1f} +/-{sem:5.1f} {m(atk, 'survival'):9.3f} "
                   f"{m(rs, 'legit_delivered'):6.3f} {m(fl, 'legit_delivered'):12.3f} "
                   f"{m(atk, 'attack_reached'):8.3f} {m(atk, 'detection_rate'):6.3f} "
                   f"{m(rs, 'false_positive_rate'):6.3f} {m(rs, 'legit_delay_ms'):6.1f}  "
                   + " ".join(f"{a[:2]}={v:.0%}" for a, v in zip(ACTIONS, mix)))
    # paired check: same scenarios for every policy?
    base = f"results/{tag}_none.csv"
    if os.path.exists(base):
        key = lambda path: [(r["attack"], r["flash"], r["flavor"]) for r in csv.DictReader(open(path))]
        ref = key(base)
        bad = [p for p in POLICIES if os.path.exists(f"results/{tag}_{p}.csv")
               and key(f"results/{tag}_{p}.csv") != ref]
        out.append("paired scenarios: " + ("OK (identical for all policies)" if not bad
                                           else "MISMATCH for " + ", ".join(bad)))


if __name__ == "__main__":
    tags = sys.argv[1:] or ["trained", "icmp_heldout"]
    lines = []
    for t in tags:
        summarize(t, lines)
    text = "\n".join(lines)
    print(text)
    with open("results/summary.txt", "w") as f:
        f.write(text + "\n")
