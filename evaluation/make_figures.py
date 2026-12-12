#!/usr/bin/env python3
"""
Figures for the report, made from the result files (nothing is re-simulated).

    cd ~/SHIELD/evaluation && ../naveenvirtual/bin/python make_figures.py
Writes results/figures/*.png (overwritten).
"""
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
FIG = os.path.join(RES, "figures")
AG = os.path.join(HERE, "..", "agents")
EX = os.path.join(HERE, "..", "explainability", "results")
os.makedirs(FIG, exist_ok=True)

# Validated categorical palette (light mode), fixed order; baseline = neutral grey
C = {"none": "#8c8c8c", "ratelimit": "#00b894", "threshold": "#f47230", "qmix": "#257de0",
     "m1": "#257de0", "m2": "#f47230", "m3": "#00b894", "noreroute": "#6a4ce2"}
ACOL = {"Allow": "#b5b5b5", "RateLimit": "#257de0", "Throttle": "#f47230",
        "Drop": "#ec4647", "Reroute": "#6a4ce2"}
NAMES = {"none": "No defence", "ratelimit": "Static rate-limit", "threshold": "Rule-based",
         "qmix": "SHIELD (QMIX)"}
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": INK2,
    "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "axes.grid.axis": "y",
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "axes.titleweight": "bold", "axes.titlesize": 11, "legend.frameon": False,
    "savefig.dpi": 200, "savefig.bbox": "tight",
})


def save(fig, name):
    fig.savefig(os.path.join(FIG, name))
    plt.close(fig)
    print("wrote", name)


def bar_labels(ax, bars, fmt="{:.2f}", pad=3):
    for b in bars:
        h = b.get_height()
        if np.isfinite(h):
            ax.annotate(fmt.format(h), (b.get_x() + b.get_width() / 2, h), xytext=(0, pad),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8, color=INK)


def attack_mean(df, m):
    d = df[df["attack"] == 1] if m in ("survival", "attack_reached", "detection_rate") else df
    v = pd.to_numeric(d[m], errors="coerce")
    if m.startswith("mtt"):
        v = v[v >= 0]
    return v.mean()


# ------------------------------------------------------------ 1 training curves
def training():
    logs = {}
    for k, d in ((1, "ckpt_v3"), (2, "ckpt_v3_seed2"), (3, "ckpt_v3_seed3")):
        p = os.path.join(AG, d, "training_log.csv")
        if os.path.exists(p):
            logs[k] = pd.read_csv(p)
    if not logs:
        return
    fig, ax = plt.subplots(figsize=(7.5, 3.8))
    for k, df in logs.items():
        r = df["total_reward"].rolling(25, min_periods=5).mean()
        ax.plot(df["episode"], r, color=C[f"m{k}"], lw=2, label=f"Model {k}")
    df = logs[min(logs)]
    eps_end = df.index[df["epsilon"] <= 0.051].min()
    if pd.notna(eps_end):
        ax.axvline(df["episode"].iloc[eps_end], color=INK2, lw=1, ls="--")
        ax.text(df["episode"].iloc[eps_end] + 5, ax.get_ylim()[0] + 10, "exploration ends",
                color=INK2, fontsize=8)
    ax.set_xlabel("Training episode")
    ax.set_ylabel("Episode reward (25-episode mean)")
    ax.set_title("Training: reward of the three independently trained models")
    ax.legend(loc="lower right")
    save(fig, "fig01_training_reward.png")

    df = logs[min(logs)]
    acts = ["allow", "ratelimit", "throttle", "drop", "reroute"]
    df["block"] = (df["episode"] - 1) // 50
    g = df.groupby("block")[acts].sum()
    share = g.div(g.sum(axis=1), axis=0)
    fig, ax = plt.subplots(figsize=(7.5, 3.6))
    bottom = np.zeros(len(share))
    x = np.arange(len(share))
    for a, lab in zip(acts, ACOL):
        ax.bar(x, share[a], 0.8, bottom=bottom, color=ACOL[lab], label=lab,
               edgecolor="white", linewidth=1)
        bottom += share[a].values
    ax.set_xticks(x, [f"{b * 50 + 1}-{b * 50 + 50}" for b in share.index], rotation=45, ha="right")
    ax.set_ylabel("Share of agent decisions")
    ax.set_xlabel("Training episodes")
    ax.set_ylim(0, 1)
    ax.set_title("Training (model 1): action mix per 50 episodes")
    ax.legend(ncol=5, loc="upper center", bbox_to_anchor=(0.5, -0.32))
    save(fig, "fig02_training_actions.png")


# ------------------------------------------------------------ 2 main comparison
def main_comparison():
    p = os.path.join(RES, "seeds.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    if "model" not in df:
        df["model"] = 1
    df["model"] = pd.to_numeric(df["model"], errors="coerce").fillna(1).astype(int)
    df["lab"] = np.where(df["policy"] == "qmix", "qmix_m" + df["model"].astype(str), df["policy"])
    pols = ["none", "ratelimit", "threshold", "qmix"]
    metrics = [("detection_rate", "Detection rate", "higher is better"),
               ("survival", "Legit traffic survival", "higher is better"),
               ("attack_reached", "Attack traffic reaching target", "lower is better"),
               ("false_positive_rate", "False-positive rate", "lower is better")]
    fig, axes = plt.subplots(1, 4, figsize=(12, 3.6))
    for ax, (m, title, note) in zip(axes, metrics):
        vals, err = [], []
        for pol in pols:
            if pol == "qmix":
                per = [attack_mean(df[df["lab"] == f"qmix_m{k}"], m) for k in (1, 2, 3)
                       if (df["lab"] == f"qmix_m{k}").any()]
                vals.append(np.mean(per))
                err.append([[np.mean(per) - min(per)], [max(per) - np.mean(per)]])
            else:
                vals.append(attack_mean(df[df["lab"] == pol], m))
                err.append([[0], [0]])
        bars = ax.bar(range(4), vals, 0.65, color=[C[p] for p in pols])
        e = np.array(err).squeeze(-1).T
        ax.errorbar([3], [vals[3]], yerr=e[:, 3:4], fmt="none", ecolor=INK, capsize=4, lw=1.2)
        fmt_ = "{:.3f}" if m == "false_positive_rate" else "{:.2f}"
        for j, b in enumerate(bars):
            top = vals[j] + (e[1, 3] if j == 3 else 0)
            ax.annotate(fmt_.format(vals[j]), (b.get_x() + b.get_width() / 2, top), xytext=(0, 3),
                        textcoords="offset points", ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_xticks(range(4), [NAMES[p].replace(" ", "\n", 1) for p in pols], fontsize=8)
        ax.set_title(title)
        ax.text(0.5, -0.30, note, transform=ax.transAxes, ha="center", fontsize=8, color=INK2)
        top = max(v for v in vals if np.isfinite(v)) + e[1, 3]
        ax.set_ylim(0, max(0.05, top * 1.18) if m == "false_positive_rate" else 1.12)
    fig.suptitle("Main evaluation: 5 evaluation seeds x 30 episodes, UDP / TCP SYN / ICMP "
                 "(SHIELD bar = mean of 3 models, whisker = best..worst model)", fontsize=10, y=1.03)
    fig.tight_layout()
    save(fig, "fig03_main_comparison.png")

    fig, ax = plt.subplots(figsize=(6.5, 3.4))
    vals, lo, hi = [], [], []
    for pol in pols:
        if pol == "qmix":
            per = [df[df["lab"] == f"qmix_m{k}"]["reward"].mean() for k in (1, 2, 3)
                   if (df["lab"] == f"qmix_m{k}").any()]
            vals.append(np.mean(per)); lo.append(np.mean(per) - min(per)); hi.append(max(per) - np.mean(per))
        else:
            s = df[df["lab"] == pol].groupby("seed")["reward"].mean()
            vals.append(s.mean()); lo.append(s.std(ddof=1)); hi.append(s.std(ddof=1))
    bars = ax.bar(range(4), vals, 0.65, color=[C[p] for p in pols])
    ax.errorbar(range(4), vals, yerr=[lo, hi], fmt="none", ecolor=INK, capsize=4, lw=1.2)
    bar_labels(ax, bars, "{:.1f}", pad=8)
    ax.axhline(0, color=INK2, lw=0.8)
    ax.set_xticks(range(4), [NAMES[p] for p in pols], fontsize=9)
    ax.set_ylabel("Mean episode reward")
    ax.set_title("Episode reward (whisker: baselines = std over seeds, SHIELD = model range)")
    save(fig, "fig04_reward.png")

    # per attack type
    fl = {0: "UDP flood", 1: "TCP SYN flood", 2: "ICMP flood (unseen)"}
    atk = df[df["attack"] == 1]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    show = ["none", "threshold", "qmix"]
    for ax, (m, title) in zip(axes, [("attack_reached", "Attack traffic reaching target (lower is better)"),
                                     ("survival", "Legit traffic survival during attack (higher is better)")]):
        w = 0.26
        for j, pol in enumerate(show):
            sub = atk[atk["policy"] == pol]
            vals = [pd.to_numeric(sub[sub["flavor"] == f][m]).mean() for f in fl]
            bars = ax.bar(np.arange(3) + (j - 1) * w, vals, w * 0.92, color=C[pol], label=NAMES[pol])
            bar_labels(ax, bars)
        ax.set_xticks(range(3), list(fl.values()))
        ax.set_ylim(0, 1.15)
        ax.set_title(title)
    axes[0].legend(loc="upper center", bbox_to_anchor=(1.1, -0.12), ncol=3)
    save(fig, "fig05_per_attack_type.png")

    # detection time
    q = df[(df["policy"] == "qmix") & (df["attack"] == 1)]
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.2), sharey=False)
    for ax, (m, title, col) in zip(axes, [("mttd_fast_ms", "Fast tier: time to first detection", C["qmix"]),
                                          ("mtt_marl_ms", "MARL tier: time to first mitigation", C["threshold"])]):
        v = pd.to_numeric(q[m], errors="coerce")
        v = v[v >= 0]
        lim = 100 if m == "mttd_fast_ms" else 500
        ax.hist(v[v <= lim], bins=np.arange(0, lim + 1, 5 if lim == 100 else 25), color=col, edgecolor="white")
        out = int((v > lim).sum())
        ax.text(0.98, 0.6, f"{out} of {len(v)} episodes\nabove {lim} ms (not shown)", transform=ax.transAxes,
                ha="right", fontsize=8, color=INK2)
        ax.axvline(v.median(), color=INK, lw=1.2, ls="--")
        ax.text(v.median(), ax.get_ylim()[1] * 0.92, f"  median {v.median():.0f} ms", color=INK, fontsize=9)
        ax.set_xlabel("milliseconds after attack start")
        ax.set_ylabel("attack episodes")
        ax.set_title(title)
    save(fig, "fig06_detection_time.png")


# ------------------------------------------------------------ 3 sensitivity
def sensitivity():
    p = os.path.join(RES, "sensitivity.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    show = ["none", "threshold", "qmix"]
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    sub = df[df["factor"] == "attack intensity"]
    levels = list(dict.fromkeys(sub["level"]))
    x = [int(l.rstrip("%")) for l in levels]
    for ax, (m, title) in zip(axes, [("attack_reached", "Attack traffic reaching target"),
                                     ("reward", "Episode reward")]):
        for pol in show:
            y = [pd.to_numeric(sub[(sub["level"] == l) & (sub["policy"] == pol)][m]).mean() for l in levels]
            ax.plot(x, y, color=C[pol], lw=2, marker="o", ms=6, label=NAMES[pol])
        ax.set_xlabel("Attack intensity (% of last-hop link capacity)")
        if m != "reward":
            ax.set_ylim(-0.03, 1.08)
        ax.set_xticks(x)
        ax.set_title(title + " vs. intensity")
    axes[0].legend(loc="center right")
    save(fig, "fig07_sensitivity_intensity.png")

    fig, axes = plt.subplots(1, 3, figsize=(12, 3.4))
    for ax, factor in zip(axes, ["link capacity", "background load", "attack type"]):
        sub = df[df["factor"] == factor]
        levels = list(dict.fromkeys(sub["level"]))
        w = 0.26
        for j, pol in enumerate(show):
            vals = [pd.to_numeric(sub[(sub["level"] == l) & (sub["policy"] == pol)]["reward"]).mean()
                    for l in levels]
            ax.bar(np.arange(len(levels)) + (j - 1) * w, vals, w * 0.92, color=C[pol], label=NAMES[pol])
        ax.set_xticks(range(len(levels)), levels)
        ax.set_title(f"Reward vs. {factor}")
        ax.axhline(0, color=INK2, lw=0.8)
    axes[0].set_ylabel("Mean episode reward")
    axes[1].legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    save(fig, "fig08_sensitivity_other.png")


# ------------------------------------------------------------ 4 adaptive attacker
def adaptive():
    p = os.path.join(RES, "adaptive.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    pats = ["constant", "pulsing", "ramp"]
    show = ["none", "threshold", "qmix"]
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.5))
    for ax, (m, title) in zip(axes, [("detection_rate", "Detection rate"),
                                     ("attack_reached", "Attack traffic reaching target"),
                                     ("reward", "Episode reward")]):
        w = 0.26
        for j, pol in enumerate(show):
            vals = [pd.to_numeric(df[(df["pattern"] == k) & (df["policy"] == pol)][m]).mean()
                    for k in range(3)]
            bars = ax.bar(np.arange(3) + (j - 1) * w, vals, w * 0.92, color=C[pol], label=NAMES[pol])
            bar_labels(ax, bars, "{:.0f}" if m == "reward" else "{:.2f}")
        ax.set_xticks(range(3), pats)
        ax.set_ylim(0, 215 if m == "reward" else 1.15)
        ax.set_title(title)
    axes[1].legend(loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=3)
    fig.suptitle("Adaptive attacker: pulsing and ramp-up floods were never seen in training "
                 "(SHIELD = mean of 3 models)", fontsize=10, y=1.03)
    save(fig, "fig09_adaptive.png")


# ------------------------------------------------------------ 5 reroute ablation
def reroute():
    p = os.path.join(RES, "reroute_ablation.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    sub = df[df["set"] == "flash"]
    pols = [("none", "No defence", C["none"]), ("qmix_noreroute", "SHIELD, Reroute disabled", C["noreroute"]),
            ("qmix", "SHIELD (full)", C["qmix"])]
    fig, axes = plt.subplots(1, 3, figsize=(11, 3.4))
    for ax, (m, title) in zip(axes, [("reward", "Episode reward"),
                                     ("flash_legit", "Legit delivery during flash crowd"),
                                     ("fpr", "False-positive rate")]):
        vals = [pd.to_numeric(sub[sub["policy"] == p][m], errors="coerce").mean() for p, _, _ in pols]
        bars = ax.bar(range(3), vals, 0.6, color=[c for _, _, c in pols])
        bar_labels(ax, bars, "{:.1f}" if m == "reward" else "{:.2f}")
        ax.set_xticks(range(3), [n.replace(", ", ",\n") for _, n, _ in pols], fontsize=8)
        ax.set_title(title)
        if m != "reward":
            ax.set_ylim(0, max(vals) * 1.25)
    fig.suptitle("Reroute ablation: 30 flash-crowd episodes, same scenarios for every policy",
                 fontsize=10, y=1.03)
    save(fig, "fig10_reroute_ablation.png")


# ------------------------------------------------------------ 6 SHAP
def shap():
    p = os.path.join(EX, "shap_explanations.csv")
    if not os.path.exists(p):
        return
    df = pd.read_csv(p)
    feats = [c[5:] for c in df.columns if c.startswith("shap_")]
    acts = [a for a in ["Allow", "RateLimit", "Throttle", "Drop", "Reroute"] if (df["action"] == a).any()]
    M = np.array([[df[df["action"] == a][f"shap_{f}"].abs().mean() for a in acts] for f in feats])
    fig, ax = plt.subplots(figsize=(6.8, 5.2))
    im = ax.imshow(M, cmap="Blues", aspect="auto")
    ax.set_xticks(range(len(acts)), [f"{a}\n(n={int((df['action'] == a).sum())})" for a in acts])
    ax.set_yticks(range(len(feats)), feats)
    ax.grid(False)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            ax.text(j, i, f"{M[i, j]:.3f}", ha="center", va="center", fontsize=7.5,
                    color="white" if M[i, j] > M.max() * 0.55 else INK)
    fig.colorbar(im, ax=ax, label="mean |SHAP value|")
    ax.set_title("Which observation features drive each action (model 1)")
    save(fig, "fig11_shap_heatmap.png")


if __name__ == "__main__":
    training()
    main_comparison()
    sensitivity()
    adaptive()
    reroute()
    shap()
