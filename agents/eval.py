#!/usr/bin/env python3
"""
Evaluate the SHIELD QMIX policy against baselines on the TCP bridge sim.

Start the server first:
    ./build/scratch/ns3-dev-tcp_bridge_server-optimized --port 9999

Usage (from ~/SHIELD/agents):
    # trained flavors only (UDP + TCP SYN)
    python3 eval.py --ckpt checkpoints/checkpoint_final.pt --flavors 0 1 \
                    --episodes 10 --out eval_trained.csv

    # held-out flavor (ICMP) — the generalization test
    python3 eval.py --ckpt checkpoints/checkpoint_final.pt --flavors 2 \
                    --episodes 10 --out eval_icmp.csv

    # baselines only, no checkpoint
    python3 eval.py --episodes 5 --out eval_baselines.csv
"""
import argparse
import csv
import numpy as np

from tcp_env_client import TCPEnvClient

N_AGENTS = 14
N_ACTIONS = 5
OBS_DIM = 12
ACTION_NAMES = ["Allow", "RateLimit", "Throttle", "Drop", "Reroute"]


# ---------------------------------------------------------------- baselines
def policy_none(obs):
    return [0] * N_AGENTS


def policy_random(obs):
    return list(np.random.randint(0, N_ACTIONS, N_AGENTS))


def policy_all_drop(obs):
    return [3] * N_AGENTS


# ------------------------------------------------------------ trained policy
def load_qmix_policy(ckpt_path):
    """
    Greedy (epsilon=0) QMIX policy loaded from checkpoint_final.pt.

    Reuses QMIXTrainer so it matches train.py exactly — no duplicated
    constructor arguments, no # ADAPT guesswork.
    """
    import torch
    from qmix_trainer import QMIXTrainer

    trainer = QMIXTrainer(
        n_agents=N_AGENTS,
        obs_dim=OBS_DIM,
        n_actions=N_ACTIONS,
        state_dim=N_AGENTS * OBS_DIM,
        device="cpu",
    )
    ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=False)
    # checkpoint from train.py uses "q_network_state_dict"
    trainer.q_network.load_state_dict(ckpt["q_network_state_dict"])
    trainer.q_network.eval()

    def policy(obs):
        return trainer.select_actions_for_all_agents(obs, epsilon=0.0)

    return policy


# ------------------------------------------------------------------ rollout
def run_episode(env, policy, flavors):
    obs = env.reset(flavors=flavors)
    total, steps = 0.0, 0
    counts = np.zeros(N_ACTIONS, dtype=int)
    while True:
        actions = policy(obs)
        for a in actions:
            counts[int(a)] += 1
        obs, reward, done, _ = env.step(actions)
        total += reward
        steps += 1
        if done:
            break
    return total, steps, counts


def evaluate(env, name, policy, episodes, flavors, writer):
    totals, all_counts = [], np.zeros(N_ACTIONS, dtype=int)
    for ep in range(episodes):
        total, steps, counts = run_episode(env, policy, flavors)
        totals.append(total)
        all_counts += counts
        writer.writerow([name, ep + 1, f"{total:.3f}", steps] + counts.tolist())
    frac = all_counts / all_counts.sum()
    print(f"\n=== {name} ({episodes} episodes) ===")
    print(f"mean reward : {np.mean(totals):8.2f}  "
          f"(std {np.std(totals):.2f}, min {np.min(totals):.2f}, "
          f"max {np.max(totals):.2f})")
    print("action mix  : " + ", ".join(
        f"{n}={f:.1%}" for n, f in zip(ACTION_NAMES, frac)))
    return float(np.mean(totals))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="localhost")
    p.add_argument("--port", type=int, default=9999)
    p.add_argument("--episodes", type=int, default=10)
    p.add_argument("--ckpt", default=None, help="trained checkpoint (optional)")
    p.add_argument("--flavors", type=int, nargs="+", default=[0, 1, 2],
                   help="0=UDP, 1=TCP SYN, 2=ICMP. "
                        "Default [0,1,2] = mixed. Use [0,1] for trained, "
                        "[2] for ICMP generalization test.")
    p.add_argument("--out", default="eval_results.csv")
    args = p.parse_args()

    print(f"Flavors: {args.flavors}  (0=UDP, 1=TCP SYN, 2=ICMP)")
    env = TCPEnvClient(host=args.host, port=args.port)

    policies = [
        ("all-NONE", policy_none),
        ("random", policy_random),
        ("all-DROP", policy_all_drop),
    ]
    if args.ckpt:
        policies.append(("QMIX greedy", load_qmix_policy(args.ckpt)))

    summary = {}
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["policy", "episode", "total_reward", "steps"] + ACTION_NAMES)
        for name, pol in policies:
            summary[name] = evaluate(env, name, pol, args.episodes,
                                     args.flavors, w)
    env.close()

    print("\n=== Summary (mean episode reward) ===")
    for name, m in summary.items():
        print(f"{name:24s} {m:8.2f}")

    if args.ckpt and "QMIX greedy" in summary:
        base = summary["all-NONE"]
        trained = summary["QMIX greedy"]
        if trained <= base:
            print("\nWARNING: QMIX greedy does not beat doing nothing. "
                  "The policy may not have learned effective mitigation "
                  "for these flavors.")
        else:
            delta = trained - base
            print(f"\nQMIX beats all-NONE by {delta:+.2f} reward/episode "
                  f"on flavors {args.flavors}.")

    print(f"\nPer-episode results saved to {args.out}")


if __name__ == "__main__":
    main()