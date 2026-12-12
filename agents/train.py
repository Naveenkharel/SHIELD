"""
agents/train.py

Main training entry point for SHIELD's QMIX agents.

Wires together:
    - TCPEnvClient   (talks to Keshav's ns-3 bridge server)
    - QMIXTrainer    (QNetwork + MixingNetwork + ReplayBuffer + train_step)

Handles:
    - flavor restriction (train on UDP + TCP SYN only, hold out ICMP)
    - epsilon-greedy exploration with decay over episodes
    - per-episode logging (console + CSV file)
    - periodic checkpointing of trained weights
    - graceful shutdown on connection errors / Ctrl+C

Usage:
    python train.py --host localhost --port 9999 --episodes 500 --flavors 0 1

NOTE on imports: matches the flat-import style used in qmix_trainer.py
(i.e. this script is meant to be run FROM INSIDE the agents/ folder, not
as a package from the project root).
"""

import argparse
import csv
import os
import random
import time

import numpy as np
import torch

from qmix_trainer import QMIXTrainer
from tcp_env_client import TCPEnvClient


def compute_epsilon(episode: int, total_episodes: int, eps_start: float = 1.0,
                     eps_end: float = 0.05, decay_fraction: float = 0.7) -> float:
    """
    Linearly decay epsilon from eps_start to eps_end over the first
    `decay_fraction` of total training episodes, then hold at eps_end.

    Example: with decay_fraction=0.7 and total_episodes=500, epsilon
    reaches eps_end by episode 350, then stays there for the remaining
    150 episodes (mostly-greedy fine-tuning phase).
    """
    decay_episodes = int(total_episodes * decay_fraction)
    if decay_episodes <= 0:
        return eps_end
    progress = min(episode / decay_episodes, 1.0)
    return eps_start + progress * (eps_end - eps_start)


def run_training(args):
    print(f"Connecting to ns-3 bridge server at {args.host}:{args.port} ...")
    env = TCPEnvClient(host=args.host, port=args.port,
                        n_agents=args.n_agents, obs_dim=args.obs_dim)
    print("Connected.")

    print(f"Training with attack flavors: {args.flavors}  "
          f"(0=UDP, 1=TCP SYN, 2=ICMP)")

    trainer = QMIXTrainer(
        n_agents=args.n_agents,
        obs_dim=args.obs_dim,
        n_actions=args.n_actions,
        state_dim=args.n_agents * args.obs_dim,
        gamma=args.gamma,
        lr=args.lr,
        buffer_capacity=args.buffer_capacity,
        target_update_freq=args.target_update_freq,
        device=args.device,
        noop_bias=args.noop_bias,
        allowed_actions=args.allowed_actions,
        reroute_hint=args.reroute_hint,
    )
    print(f"Allowed actions: {trainer.allowed_actions}  "
          f"(0=Allow, 1=RateLimit, 2=Throttle, 3=Drop, 4=Reroute)")

    os.makedirs(args.checkpoint_dir, exist_ok=True)
    log_path = os.path.join(args.checkpoint_dir, "training_log.csv")
    log_file = open(log_path, "w", newline="")
    log_writer = csv.writer(log_file)
    METRICS = ["detection_rate", "false_positive_rate", "survival", "legit_delivered",
               "attack_reached", "mttd_fast_ms", "mtt_marl_ms"]
    ACTION_NAMES = ["allow", "ratelimit", "throttle", "drop", "reroute"]
    log_writer.writerow(["episode", "total_reward", "avg_loss", "epsilon", "steps", "duration_sec",
                         "attack", "flash", "flavor"] + METRICS + ACTION_NAMES)

    try:
        for episode in range(1, args.episodes + 1):
            epsilon = compute_epsilon(episode, args.episodes,
                                       args.eps_start, args.eps_end, args.eps_decay_fraction)

            # ---- flavor-restricted reset ----
            obs = env.reset(flavors=args.flavors, steps=args.steps,
                            p_attack=args.p_attack, p_flash=args.p_flash)
            action_counts = np.zeros(5, dtype=int)

            done = False
            total_reward = 0.0
            losses = []
            step_count = 0
            episode_start = time.time()

            while not done:
                actions = trainer.select_actions_for_all_agents(obs, epsilon=epsilon)
                next_obs, reward, done, info = env.step(actions)
                for a in actions:
                    action_counts[int(a)] += 1

                state = obs.flatten()
                next_state = next_obs.flatten()
                trainer.replay_buffer.push(obs, actions, reward, next_obs, state, next_state, done)

                loss = trainer.train_step(batch_size=args.batch_size)
                if loss is not None:
                    losses.append(loss)

                obs = next_obs
                total_reward += reward
                step_count += 1

                if step_count >= args.max_steps_per_episode:
                    break

            duration = time.time() - episode_start
            avg_loss = float(np.mean(losses)) if losses else None

            ep = info.get("episode", {})
            mix = action_counts / max(1, action_counts.sum())
            print(f"Episode {episode}/{args.episodes} | "
                  f"reward={total_reward:.3f} | "
                  f"avg_loss={avg_loss if avg_loss is None else round(avg_loss, 4)} | "
                  f"epsilon={epsilon:.3f} | steps={step_count} | {duration:.1f}s | "
                  f"atk={int(ep.get('attack', 0))} flash={int(ep.get('flash', 0))} "
                  f"surv={ep.get('survival', float('nan')):.3f} "
                  f"fpr={ep.get('false_positive_rate', float('nan')):.4f} | "
                  + " ".join(f"{n[:2]}={m:.0%}" for n, m in zip(ACTION_NAMES, mix)))

            log_writer.writerow([episode, total_reward, avg_loss, epsilon, step_count, round(duration, 2),
                                 int(ep.get("attack", 0)), int(ep.get("flash", 0)), ep.get("flavor", "")]
                                + [ep.get(m, "") for m in METRICS] + action_counts.tolist())
            log_file.flush()

            if episode % args.checkpoint_every == 0:
                save_checkpoint(trainer, args.checkpoint_dir, f"checkpoint_ep{episode}.pt")

        save_checkpoint(trainer, args.checkpoint_dir, "checkpoint_final.pt")

    except KeyboardInterrupt:
        print("\nTraining interrupted by user. Saving current progress before exiting...")
        save_checkpoint(trainer, args.checkpoint_dir, "checkpoint_interrupted.pt")

    except ConnectionError as e:
        print(f"\nLost connection to ns-3 server: {e}")
        print("Saving current progress before exiting...")
        save_checkpoint(trainer, args.checkpoint_dir, "checkpoint_on_disconnect.pt")

    finally:
        log_file.close()
        env.close()
        print("Training session ended, connection closed.")


def save_checkpoint(trainer: QMIXTrainer, checkpoint_dir: str, filename: str):
    path = os.path.join(checkpoint_dir, filename)
    torch.save({
        "q_network_state_dict": trainer.q_network.state_dict(),
        "mixing_network_state_dict": trainer.mixing_network.state_dict(),
        # eval.py reads this so train/eval always use the same action set
        "allowed_actions": trainer.allowed_actions,
    }, path)
    print(f"  -> saved checkpoint: {path}")


def parse_args():
    parser = argparse.ArgumentParser(description="Train SHIELD's QMIX agents against the ns-3 bridge.")

    # Connection
    parser.add_argument("--host", type=str, required=True,
                        help="ns-3 server host (IP or 'localhost' if tunneled)")
    parser.add_argument("--port", type=int, default=9999)

    # Environment / agent dimensions
    parser.add_argument("--n_agents", type=int, default=14)
    parser.add_argument("--obs_dim", type=int, default=12)
    parser.add_argument("--n_actions", type=int, default=5)

    # Attack flavor restriction (train/test split)
    parser.add_argument("--flavors", type=int, nargs="+", default=[0, 1],
                        help="Attack flavors allowed during training. "
                             "0=UDP, 1=TCP SYN, 2=ICMP. "
                             "Default [0, 1] = train on UDP+TCP SYN, hold out ICMP.")

    parser.add_argument("--steps", type=int, default=200,
                        help="100 ms steps per episode (sim side)")
    parser.add_argument("--p_attack", type=float, default=0.85,
                        help="probability an episode contains an attack")
    parser.add_argument("--p_flash", type=float, default=0.25,
                        help="probability of a legit flash crowd (Reroute's use case)")
    parser.add_argument("--reroute_hint", type=float, default=0.5,
                        help="while exploring at a router whose link to the target is "
                             "saturated (with a usable detour), try Reroute with this "
                             "probability; 0 = plain epsilon-greedy")
    parser.add_argument("--allowed_actions", type=int, nargs="+", default=[0, 1, 2, 3, 4],
                        help="Actions the agents may use (default: all five, Reroute included). "
                             "Pass 0 1 2 3 to train without Reroute.")

    # Training hyperparameters
    parser.add_argument("--episodes", type=int, default=500)
    parser.add_argument("--max_steps_per_episode", type=int, default=500,
                        help="Safety cap in case the server never returns done=True.")
    parser.add_argument("--batch_size", type=int, default=64)
    parser.add_argument("--gamma", type=float, default=0.9,
                        help="Reward is nearly myopic here (UDP background, exogenous attack timing); 0.99 only adds variance.")
    parser.add_argument("--noop_bias", type=float, default=0.6,
                        help="When exploring, probability of choosing Allow.")
    parser.add_argument("--lr", type=float, default=1e-4)
    parser.add_argument("--buffer_capacity", type=int, default=50000)
    parser.add_argument("--target_update_freq", type=int, default=200)

    # Epsilon-greedy exploration schedule
    parser.add_argument("--eps_start", type=float, default=1.0)
    parser.add_argument("--eps_end", type=float, default=0.05)
    parser.add_argument("--eps_decay_fraction", type=float, default=0.7,
                        help="Fraction of total episodes over which epsilon decays.")

    # Checkpointing / device
    parser.add_argument("--checkpoint_dir", type=str, default="checkpoints")
    parser.add_argument("--seed", type=int, default=None,
                        help="seed for network initialisation, exploration and replay sampling "
                             "(the scenario sequence is set by the server's SHIELD_RUN)")
    parser.add_argument("--checkpoint_every", type=int, default=50)
    parser.add_argument("--device", type=str, default="cpu", choices=["cpu", "cuda"])

    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    if args.seed is not None:
        random.seed(args.seed)
        np.random.seed(args.seed)
        torch.manual_seed(args.seed)
        print(f"Seed: {args.seed}")
    run_training(args)