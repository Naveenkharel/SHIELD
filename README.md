# SHIELD

> **Run only the dashboard on another computer:** see [docs/RUN_DASHBOARD_ON_ANOTHER_COMPUTER.md](docs/RUN_DASHBOARD_ON_ANOTHER_COMPUTER.md).

SHIELD is an ns-3-based network security simulation for training and evaluating
defense policies against network attacks. It includes a simulation controller,
attack traffic models, telemetry and reward calculation, and a TCP bridge for
external agents.

## Requirements

- Ubuntu or another Linux distribution with Bash
- Python 3
- A C++ toolchain and the dependencies required by ns-3
- ns-3.48

The setup script installs the Ubuntu build dependencies and builds ns-3.48 in
`$HOME/ns-3.48` by default. It requires `sudo` for installing packages and an
internet connection for downloading ns-3.

## Setup

From the repository root:

```bash
./scripts/setup_ns3.sh
./scripts/link_sim.sh
```

To install ns-3 somewhere else, set `NS3_ROOT` consistently for both commands:

```bash
NS3_ROOT=/path/to/ns-3.48 ./scripts/setup_ns3.sh
NS3_ROOT=/path/to/ns-3.48 ./scripts/link_sim.sh
```

The link script makes the project simulation sources available under ns-3's
`scratch/` directory without copying them into the repository.

## Build and run the TCP bridge

Build the linked sources from the ns-3 directory:

```bash
cd "$HOME/ns-3.48"
./ns3 build
cd /path/to/SHIELD
```

Start one environment on the default port, 9999:

```bash
BIN="$HOME/ns-3.48/build/scratch/ns3.48-tcp_bridge_server-optimized" \
  ./scripts/launch_parallel_envs.sh 1
```

The launcher supports multiple environments on ports 9999, 10000, and so on.
Set `BIN` if your ns-3 build produces the bridge binary at another path.

Stop all environments started by the launcher with:

```bash
./scripts/stop_parallel_envs.sh
```

## TCP protocol

The bridge accepts one JSON object per line. A client must reset before sending
steps:

```json
{"cmd":"reset"}
{"cmd":"step","actions":[0,0,0,0,0,0,0,0,0,0,0,0,0,0]}
{"cmd":"close"}
```

`reset` and `step` return an observation with 14 nodes and 12 features per
node. A step response also includes `reward` and `done`; an episode contains
200 steps.

## Tests

With the bridge running on port 9999, run the client checks from another
terminal:

```bash
python3 tests/test_tcp_client.py
python3 tests/test_unexpected_disconnect.py
```

The ns-3 simulation executable also contains reproducibility, benchmark, and
observation-shape checks. Run those through the ns-3 build after linking the
sources.

## Live dashboard

A Flask app that runs two copies of the NSFNET simulation side by side: one
undefended, one protected by the trained QMIX agents (`agents/ckpt_v3`).
The operator launches a UDP, TCP SYN or ICMP flood (timing pattern:
constant, pulsing or ramp-up; intensity, duration, entry and target router,
optional legit flash crowd) and watches, every 100 ms:

- the topology with live legit/attack load on every link and each router's action
- legit throughput, attack reaching the target and queues: undefended vs SHIELD
- live detection rate, false-positive rate, fast-tier and reroute activity
- a SHAP explanation of any router's decision (click the router)
- an event log and the end-of-run comparison table

Run it from a terminal (it starts its own ns-3 servers on ports 9601-9602):

```bash
cd ~/SHIELD/dashboard && ../naveenvirtual/bin/python app.py
```

Then open http://localhost:5050. Stop it with Ctrl-C; it also stops both ns-3 servers.

## Explainability (SHAP)

`explainability/shap_explainer.py` computes exact Shapley values of a
router's Q-network output over its 12 features, against 50 normal-traffic
background samples (`explainability/background.npy`). The dashboard uses it
live. `run_shap_analysis.py` explains every mitigation decision over 20
episodes and writes per-feature importance per action and the explanation
latency:

```bash
cd ~/SHIELD/explainability && ../naveenvirtual/bin/python run_shap_analysis.py
```

## Evaluation

Everything is in `evaluation/`; results are written to `evaluation/results/`.

| Script | What it measures |
|---|---|
| `seeds.py` | main result: the 3 trained models and the baselines over 5 evaluation seeds, all attack types, Wilcoxon signed-rank test |
| `adaptive.py` | pulsing and ramp-up attackers (never seen in training) against all 3 models |
| `sensitivity.py` | link capacity, attack intensity, attack type and background load |
| `reroute_ablation.py` | QMIX vs QMIX without Reroute vs forced Reroute, with packet traces |
| `overhead.py` | communication overhead of neighbour messages |
| `make_figures.py` | every result figure, in `results/figures/` |
| `run_eval.sh` + `summarize_eval.py` | single-model paired comparison (older quick check) |

Packet-capture proof of the three floods (Wireshark-readable `.pcap` files and
a decoded summary) is in `evaluation/results/pcap/`; regenerate it with
`./ns3 run "main-sim pcap $HOME/SHIELD/evaluation/results/pcap"` from the ns-3
folder.

Two Word documents in `docs/` describe the project: `SHIELD_Project_Explained.docx`
(every part of the system and the dashboard) and `SHIELD_Results.docx`
(results with graphs and their explanation, for the report's results and
conclusion chapters).

The SHAP explanation latency is written to `evaluation/results/shap_latency.txt`
by `explainability/run_shap_analysis.py`. See `docs/DEFENSE_SYSTEM.md` for
how the defence works and the latest results.

## Repository layout

```text
agents/          QMIX agents, training; trained models ckpt_v3 (seed 1, used by the
                 dashboard), ckpt_v3_seed2, ckpt_v3_seed3
anomaly/         (empty; label-free anomaly detection lives in sim/ns3/fast_tier.h)
configs/         (empty)
dashboard/       Flask live dashboard (app.py, engine.py, templates/, static/)
docs/            How the defence system works, results, the two Word documents
evaluation/      Evaluation scripts and results/
explainability/  SHAP explainer and offline analysis
scripts/         ns-3 setup, linking, and environment management
sim/ns3/         Core ns-3 simulation sources
sim/tcp_bridge/  TCP server that exposes the simulation to clients
tests/           Python integration and disconnect tests
```
