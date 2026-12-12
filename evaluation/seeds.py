#!/usr/bin/env python3
"""
Main evaluation (proposal 4.13): the three independently trained QMIX models
and the baselines, over 5 evaluation seeds, all three attack types.

Two kinds of randomness are reported separately:
  * evaluation seed (SHIELD_RUN 1..5): fixes the sequence of scenarios
    (entry, target, attack type, intensity, flash crowd, timing).  Within one
    seed every policy faces the same scenarios -> paired comparison.
  * training seed (model 1, 2, 3): three QMIX models trained from scratch
    with different seeds.  Their spread shows how repeatable training is.

Values are the mean over the 5 evaluation seeds; "+/-" is the standard
deviation across evaluation seeds for baselines and for each model, and
across the three models for the "QMIX (3 models)" row.

    cd ~/SHIELD/evaluation && ../naveenvirtual/bin/python seeds.py
Writes results/seeds.csv and results/seeds.txt (overwritten).
"""
import argparse
import os

import numpy as np
from scipy.stats import wilcoxon

from common import MODEL_CKPTS, RESULTS, mean_metric, run_parallel, write_csv

BASELINES = ["none", "ratelimit", "threshold"]
SHOW = [("reward", "reward"), ("detection_rate", "detect"), ("false_positive_rate", "FPR"),
        ("survival", "surv"), ("legit_delivered", "legit"), ("attack_reached", "atkReach"),
        ("mttd_fast_ms", "MTTD ms"), ("mtt_marl_ms", "MARL ms")]


def label(r):
    return f"qmix_m{r['model']}" if r["policy"] == "qmix" else r["policy"]


def per_seed(rows, lab, m, seeds):
    vals = []
    for s in seeds:
        rs = [r for r in rows if label(r) == lab and r["seed"] == s]
        vals.append(np.mean([r["reward"] for r in rs]) if m == "reward" else mean_metric(rs, m))
    return np.array(vals, dtype=float)


def fmt(m, mean, sd):
    return f"{mean:9.1f}+/-{sd:5.1f}" if m in ("reward", "mttd_fast_ms", "mtt_marl_ms") \
        else f"{mean:9.3f}+/-{sd:5.3f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3, 4, 5])
    ap.add_argument("--models", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--episodes", type=int, default=30)
    ap.add_argument("--flavors", type=int, nargs="+", default=[0, 1, 2])
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    common = dict(episodes=args.episodes, flavors=args.flavors, scenario=dict(steps=200))
    jobs = [dict(name=f"seed{s}", policy=p, env={"SHIELD_RUN": s}, **common)
            for s in args.seeds for p in BASELINES]
    jobs += [dict(name=f"seed{s}", policy="qmix", model=k, ckpt=MODEL_CKPTS[k],
                  env={"SHIELD_RUN": s}, **common)
             for s in args.seeds for k in args.models]
    rows = run_parallel(jobs, args.workers, base_port=9300)
    labels = BASELINES + [f"qmix_m{k}" for k in args.models]
    for r in rows:
        r["seed"] = int(r["job"][4:])
    rows.sort(key=lambda r: (r["seed"], labels.index(label(r)), r["episode"]))
    write_csv(rows, os.path.join(RESULTS, "seeds.csv"))

    out = [f"Main evaluation: {len(args.models)} trained QMIX models x evaluation seeds {args.seeds}, "
           f"{args.episodes} episodes per seed, attack types {args.flavors} (0 UDP, 1 TCP SYN, 2 ICMP)",
           "Mean over evaluation seeds; +/- = std across evaluation seeds "
           "(for 'QMIX (3 models)': std across the trained models).", ""]
    out.append(f"{'policy':17s}" + "".join(f"{lbl:>17s}" for _, lbl in SHOW))
    per = {}
    for lab in labels:
        line = f"{lab:17s}"
        for m, _ in SHOW:
            v = per_seed(rows, lab, m, args.seeds)
            per[(lab, m)] = v
            line += fmt(m, np.nanmean(v), np.nanstd(v, ddof=1))
        out.append(line)
    line = f"{'QMIX (3 models)':17s}"
    agg = {}
    for m, _ in SHOW:
        mm = np.array([np.nanmean(per[(f'qmix_m{k}', m)]) for k in args.models])
        agg[m] = mm
        line += fmt(m, mm.mean(), mm.std(ddof=1) if len(mm) > 1 else 0.0)
    out.append(line)

    out += ["", "Paired comparison on episode reward (Wilcoxon signed-rank, same scenarios):"]
    for k in args.models:
        q = [r for r in rows if label(r) == f"qmix_m{k}"]
        for b in BASELINES:
            o = [r for r in rows if label(r) == b]
            same = all((x["seed"], x["entry"], x["target"], x["flavor"], x["attack"], x["flash"],
                        x["intensity"]) ==
                       (y["seed"], y["entry"], y["target"], y["flavor"], y["attack"], y["flash"],
                        y["intensity"]) for x, y in zip(q, o))
            d = np.array([x["reward"] - y["reward"] for x, y in zip(q, o)])
            _, pval = wilcoxon(d[d != 0]) if np.any(d != 0) else (np.nan, 1.0)
            out.append(f"  model {k} vs {b:10s}: mean diff {d.mean():+7.2f}/episode, better in "
                       f"{np.sum(d > 0)}/{len(d)}, p = {pval:.1e} (paired: {'yes' if same else 'NO'})")

    det, surv = agg["detection_rate"], agg["survival"]
    out += ["", "Proposal expected outcomes (QMIX, mean of the 3 models; range = worst..best model):",
            f"  detection rate > 88%   : {det.mean():.1%} ({det.min():.1%}..{det.max():.1%})  -> "
            f"{'met' if det.min() > 0.88 else 'NOT met by every model'}",
            f"  legit survival > 78%   : {surv.mean():.1%} ({surv.min():.1%}..{surv.max():.1%})  -> "
            f"{'met' if surv.min() > 0.78 else 'NOT met by every model'}",
            f"  sub-second detection   : fast tier {agg['mttd_fast_ms'].mean():.0f} ms, "
            f"MARL {agg['mtt_marl_ms'].mean():.0f} ms"]
    text = "\n".join(out)
    print("\n" + text)
    with open(os.path.join(RESULTS, "seeds.txt"), "w") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
