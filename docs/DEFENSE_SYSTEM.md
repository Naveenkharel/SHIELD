# SHIELD defence system: how it works and how to run it

## Two-tier response (proposal)

| Tier | Period | What it does |
|---|---|---|
| Fast tier (`sim/ns3/fast_tier.h`) | 10 ms | Per router, learns a baseline of arrivals and queue growth during 0.5–2.9 s. After 2 consecutive samples above mean + 3σ, it rate-limits (50%) the router's *suspicious* flows. It is temporary: the next MARL step overrides it. |
| Slow tier (QMIX, `agents/`) | 100 ms | 14 router agents choose Allow / RateLimit (keep 50%) / Throttle (keep 10%) / Drop / Reroute. MARL has final authority. |

**Suspicious flows** (`defense_state.h`, `fast_tier.h`) are found without labels. A flow is suspicious if it:
- carries at least 10% of the router's egress and at least 3 packets per 10 ms, and
- is new since the baseline window, or runs 1.5× above its own baseline peak.

Long-lived legit heavy flows are therefore never filtered. Actions 1–3 only touch suspicious flows.

**Reroute** (`reroute_manager.h`):
- blocks the router's normal next-hop link toward the target
- picks the widest shortest detour (largest bottleneck capacity)
- accepts the change only if every router still reaches the target
- installs /32 static routes, and removes them when no router requests rerouting

After any route change, routers re-learn the profile of their *transit* flows for 300 ms, so traffic that routing moved is not mistaken for a new attack. Traffic entering from a host port (where attacks enter) is never re-learned.

## Observation (14 routers × 12 features, label-free)

| # | Feature | # | Feature |
|---|---|---|---|
| 0 | queue occupancy | 6 | queue on the link toward the target |
| 1 | queue growth | 7 | utilisation of that link |
| 2 | arrival rate | 8 | best-detour capacity / normal link capacity |
| 3 | severity: suspicious traffic to the target / path capacity | 9 | max neighbour queue |
| 4 | HHI flow concentration | 10 | this router's own reroute is in force |
| 5 | anomaly z-score vs own baseline | 11 | hops to the target / 5 |

## Reward (`reward_math.h`, ground-truth labels used only here)

```
r = legit bytes delivered / sent
  - 2.0 × max(0, attack load at victim − 0.05)
  - 0.5 × mean queue
  - 1.0 × legit packets dropped by the defence / legit sent   (collateral)
  - 0.1 × routers that switched Reroute on/off                (route-flap damping)
  - Σ action cost (RL 0.01, TH 0.07, DROP 0.11, RR 0.03; ×4 at unstressed routers)
```

Each action wins in its own regime. These are paired sweeps, all `tests/test_reward_math.cpp` checks pass:

| Situation | Best action |
|---|---|
| Low-rate flood | RateLimit |
| Medium flood | Throttle |
| Full-rate flood | Drop |
| Flash crowd congesting a link | Reroute (at the congested router) |
| Nothing wrong | Allow |

## Attack traffic

| Flood | Packet | Rate at intensity i (C = last link into the target) |
|---|---|---|
| UDP | IPv4 + UDP, 1,500 B | i × C / 1,472 B |
| TCP SYN | IPv4 + TCP, SYN flag only, 40 B | i × C / 1,500 B (packets/s of an MTU flood) |
| ICMP | IPv4 + ICMP Echo Request, 1,028 B | i × C / 1,028 B |

Packets leave with exponential gaps (`flood_shape.h`). Timing pattern: constant (training), pulsing (0.4 s on / 0.6 s off) or ramp-up (5 % → 100 %), the last two used only for testing. Packet captures proving the protocols: `evaluation/results/pcap/` (`./ns3 run "main-sim pcap <dir>"`).

## Results (three trained models, `evaluation/results/`)

Full results with figures and explanations: `docs/SHIELD_Results.docx`. Main evaluation (`seeds.txt`, 5 seeds × 30 episodes, UDP/SYN/ICMP, paired):

| Policy | Reward | Detection | FPR | Survival | Attack reaching target |
|---|---|---|---|---|---|
| none | 143.6 | 0.011 | 0.002 | 0.920 | 0.907 |
| static rate-limit | 70.0 | 0.997 | 0.123 | 0.883 | 0.273 |
| rule-based | 174.1 | 0.779 | 0.040 | 0.930 | 0.280 |
| **QMIX, mean of 3 models** | **179.4 ± 4.7** | **0.914** | **0.019** | **0.946** | **0.164** |

- Models 1 and 2 beat the rule-based baseline (Wilcoxon p ≤ 6e-11); model 3 ties it on reward (it over-uses RateLimit) while having the best detection.
- Fast-tier detection median 18 ms; first MARL mitigation median 163 ms.
- Unseen ICMP: 15 % of the attack reaches the target. Adaptive attackers (`adaptive.txt`): pulsing 20 %, ramp-up 24 % (rule-based 37 % / 51 %).
- Reroute ablation (`reroute_ablation.txt`): +7.0 reward per episode on flash-heavy scenarios, flash legit delivery 0.78 vs 0.59, FPR 0.031 vs 0.107; 0 packets on the normal link while a reroute is in force. QMIX rerouted only in episodes with a flash crowd.
- SHAP latency median 16 ms; neighbour-message overhead at most 0.003 % of a link.

**Not done:** labelled baselines and MAPPO, CIC-DDoS2019-derived traffic, RED/CoDel queues, multi-entry attacks.

## Run it

Build (from the ns-3 folder):
```bash
cd ~/Documents/ns-3-dev && ./ns3 build tcp_bridge_server main-sim
```

Reroute validation (checklist stages 1–8, packet-level evidence, should end `55 passed, 0 failed`):
```bash
cd ~/Documents/ns-3-dev && ./ns3 run "main-sim validate"
```

Reward unit test:
```bash
cd ~/SHIELD && c++ -std=c++17 -I sim/ns3 tests/test_reward_math.cpp -o /tmp/trm && /tmp/trm
```

Train (start the server first; this overwrites `ckpt_v3/`):
```bash
cd ~/Documents/ns-3-dev && ./build/scratch/ns3-dev-tcp_bridge_server-optimized --port 9999 > server_train.log 2>&1
```
```bash
cd ~/SHIELD/agents && ../naveenvirtual/bin/python train.py --host localhost --port 9999 --episodes 600 --flavors 0 1 --p_flash 0.5 --eps_decay_fraction 0.6 --checkpoint_dir ckpt_v3 --checkpoint_every 100 --seed 1
```

Evaluate. Stop the training server first; `run_eval.sh` refuses to run if the port is busy. This overwrites `evaluation/results/`:
```bash
cd ~/SHIELD/evaluation && export BIN=~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-optimized PYTHON=../naveenvirtual/bin/python && ./run_eval.sh ../agents/ckpt_v3/checkpoint_final.pt "0 1" 30 trained && ./run_eval.sh ../agents/ckpt_v3/checkpoint_final.pt "2" 30 icmp_heldout && $PYTHON summarize_eval.py
```

Note: episodes shorter than about 100 steps cut attacks short, because an attack always ends at least 3 s before the episode ends.
