#!/usr/bin/env python3
"""
Offline SHAP analysis of the trained QMIX router agents.

1. Background: runs QMIX on attack-free, flash-free episodes and stores 500
   normal router observations in explainability/background.npy (the
   explainer uses 50 of them, as in the proposal).
2. Explains every mitigation decision (any action other than Allow) taken
   during evaluation episodes, plus a sample of Allow decisions.
3. Writes
     explainability/results/shap_explanations.csv  one row per explained decision
     explainability/results/shap_summary.txt       mean |SHAP| per feature and action
     evaluation/results/shap_latency.txt           explanation latency (proposal 4.13.7)

    cd ~/SHIELD/explainability && ../naveenvirtual/bin/python run_shap_analysis.py
"""
import argparse
import csv
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "evaluation"))
from common import DEFAULT_BIN, start_server  # noqa: E402
from shap_explainer import ACTIONS, DEFAULT_BACKGROUND, FEATURES, ShapExplainer  # noqa: E402
from tcp_env_client import TCPEnvClient  # noqa: E402  (path set by common)


def greedy(explainer, obs):
    return explainer.q_values(obs).argmax(1).tolist()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9500)
    ap.add_argument("--episodes", type=int, default=20)
    ap.add_argument("--allow_sample", type=float, default=0.01)
    args = ap.parse_args()
    out_dir = os.path.join(HERE, "results")
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(os.path.join(HERE, "..", "evaluation", "results"), exist_ok=True)

    log = os.path.join(out_dir, "server.log")
    srv = start_server(DEFAULT_BIN, args.port, {"SHIELD_RUN": 11}, log)
    try:
        env = TCPEnvClient("localhost", args.port)

        # ---- 1. background of normal behaviour ----
        tmp = ShapExplainer(background=np.zeros((1, 12)))     # network only
        normal = []
        for _ in range(4):
            obs = env.reset(flavors=[0], attack=0, flash=0, steps=150)
            done = False
            while not done:
                obs, _, done, _ = env.step(greedy(tmp, obs))
                normal.extend(obs.tolist())
        normal = np.array(normal, dtype=np.float32)
        bg = normal[np.random.default_rng(0).choice(len(normal), 500, replace=False)]
        np.save(DEFAULT_BACKGROUND, bg)
        print(f"background: {len(bg)} normal observations saved to {DEFAULT_BACKGROUND}")

        ex = ShapExplainer()
        rng = np.random.default_rng(1)
        rows, max_err = [], 0.0
        for ep in range(args.episodes):
            obs = env.reset(flavors=[0, 1, 2], steps=200)
            done, k = False, 0
            while not done:
                acts = greedy(ex, obs)
                for r, a in enumerate(acts):
                    if a == 0 and rng.random() > args.allow_sample:
                        continue
                    e = ex.explain(obs[r], a)
                    max_err = max(max_err, abs(sum(e["phi"]) - (e["q"] - e["base"])))
                    rows.append(dict(episode=ep + 1, step=k, router=r, action=ACTIONS[a],
                                     latency_ms=e["latency_ms"], q=e["q"], base=e["base"],
                                     **{f"obs_{n}": float(obs[r][i]) for i, (n, _) in enumerate(FEATURES)},
                                     **{f"shap_{n}": e["phi"][i] for i, (n, _) in enumerate(FEATURES)}))
                obs, _, done, _ = env.step(acts)
                k += 1
            print(f"episode {ep + 1}/{args.episodes}: {len(rows)} decisions explained", flush=True)
        env.close()
    finally:
        srv.kill()
        srv.wait()

    with open(os.path.join(out_dir, "shap_explanations.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = [f"SHAP summary: {len(rows)} explained decisions over {args.episodes} episodes",
             f"(exact Shapley values, 50 background samples; max additivity error {max_err:.2e})", "",
             "Mean |SHAP| per feature, by chosen action (larger = more influence):",
             f"{'feature':32s}" + "".join(f"{a:>11s}" for a in ACTIONS)]
    for i, (n, label) in enumerate(FEATURES):
        vals = []
        for a in ACTIONS:
            v = [abs(r[f"shap_{n}"]) for r in rows if r["action"] == a]
            vals.append(np.mean(v) if v else float("nan"))
        lines.append(f"{label:32s}" + "".join(f"{v:11.4f}" for v in vals))
    lines.append(f"{'(decisions explained)':32s}" +
                 "".join(f"{sum(r['action'] == a for r in rows):11d}" for a in ACTIONS))
    lines += ["", "Top 3 features per action (share of total |SHAP|):"]
    for a in ACTIONS:
        rs = [r for r in rows if r["action"] == a]
        if not rs:
            continue
        m = np.array([[abs(r[f"shap_{n}"]) for n, _ in FEATURES] for r in rs]).mean(0)
        top = np.argsort(-m)[:3]
        lines.append(f"  {a:10s}: " + ", ".join(f"{FEATURES[i][1]} {m[i] / m.sum():.0%}" for i in top))
    text = "\n".join(lines)
    print("\n" + text)
    with open(os.path.join(out_dir, "shap_summary.txt"), "w") as f:
        f.write(text + "\n")

    lat = np.array([r["latency_ms"] for r in rows])
    lat_txt = (f"SHAP explanation latency (proposal 4.13.7), {len(lat)} explanations on CPU:\n"
               f"  mean {lat.mean():.1f} ms, median {np.median(lat):.1f} ms, "
               f"95th percentile {np.percentile(lat, 95):.1f} ms, max {lat.max():.1f} ms\n"
               f"  requirement: explanation within 2 s of the action -> "
               f"{'met' if np.percentile(lat, 95) < 2000 else 'NOT met'}\n")
    print(lat_txt)
    with open(os.path.join(HERE, "..", "evaluation", "results", "shap_latency.txt"), "w") as f:
        f.write(lat_txt)


if __name__ == "__main__":
    main()
