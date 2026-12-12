#!/usr/bin/env python3
"""
Adaptive-attacker test.  The models are trained only on constant-rate UDP and
TCP SYN floods.  Here the attacker changes the TIMING of the flood:

  constant : full rate for the whole attack (as in training)
  pulsing  : 0.4 s on / 0.6 s off bursts (a "pulsing"/shrew-style flood that
             tries to slip between detection windows and let the defence
             relax between bursts)
  ramp     : rate rises slowly from 5 % to 100 % over the attack (tries to
             stay below the detection threshold at the start and drag the
             detector's idea of "normal" upward)

All three attack types (UDP, TCP SYN, ICMP), attack in every episode, no
flash crowd.  Every policy faces the same scenarios (same SHIELD_RUN).

    cd ~/SHIELD/evaluation && ../naveenvirtual/bin/python adaptive.py
Writes results/adaptive.csv and results/adaptive.txt (overwritten).
"""
import argparse
import os

import numpy as np

from common import MODEL_CKPTS, PATTERN_NAMES, RESULTS, mean_metric, run_parallel, write_csv

BASELINES = ["none", "threshold"]
COLS = [("reward", "reward"), ("detection_rate", "detect"), ("false_positive_rate", "FPR"),
        ("survival", "surv"), ("attack_reached", "atkReach"), ("mttd_fast_ms", "MTTD ms")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=20)
    ap.add_argument("--models", type=int, nargs="+", default=[1, 2, 3])
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--seed", type=int, default=11)
    args = ap.parse_args()
    os.makedirs(RESULTS, exist_ok=True)

    jobs = []
    for pat in (0, 1, 2):
        base = dict(name=f"adapt{pat}", env={"SHIELD_RUN": args.seed}, episodes=args.episodes,
                    flavors=[0, 1, 2],
                    scenario=dict(steps=200, attack=1, flash=0, attack_pattern=pat))
        jobs += [dict(base, policy=p) for p in BASELINES]
        jobs += [dict(base, policy="qmix", model=k, ckpt=MODEL_CKPTS[k]) for k in args.models]
    rows = run_parallel(jobs, args.workers, base_port=9500 + 60)
    write_csv(rows, os.path.join(RESULTS, "adaptive.csv"))

    labels = BASELINES + [f"qmix_m{k}" for k in args.models]

    def lab(r):
        return f"qmix_m{r['model']}" if r["policy"] == "qmix" else r["policy"]

    out = [f"Adaptive-attacker test: {args.episodes} attack episodes per pattern and policy "
           f"(SHIELD_RUN={args.seed}, paired; UDP, TCP SYN and ICMP mixed).",
           "Models were trained on constant-rate floods only.", ""]
    for pat in (0, 1, 2):
        out.append(f"--- {PATTERN_NAMES[pat]} ---")
        out.append(f"{'policy':16s}" + "".join(f"{c:>10s}" for _, c in COLS))
        qm = []
        for l in labels:
            rs = [r for r in rows if r["job"] == f"adapt{pat}" and lab(r) == l]
            vals = [np.mean([r["reward"] for r in rs])] + [mean_metric(rs, m) for m, _ in COLS[1:]]
            if l.startswith("qmix"):
                qm.append(vals)
            out.append(f"{l:16s}" + f"{vals[0]:10.1f}" +
                       "".join(f"{v:10.3f}" if m != "mttd_fast_ms" else f"{v:10.1f}"
                               for v, (m, _) in zip(vals[1:], COLS[1:])))
        qm = np.array(qm)
        out.append(f"{'QMIX mean':16s}" + f"{qm[:, 0].mean():10.1f}" +
                   "".join(f"{v:10.3f}" if m != "mttd_fast_ms" else f"{v:10.1f}"
                           for v, (m, _) in zip(np.nanmean(qm[:, 1:], axis=0), COLS[1:])))
        out.append("")
    text = "\n".join(out)
    print("\n" + text)
    with open(os.path.join(RESULTS, "adaptive.txt"), "w") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
