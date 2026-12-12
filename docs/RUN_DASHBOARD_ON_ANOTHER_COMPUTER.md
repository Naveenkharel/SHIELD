# Running the SHIELD dashboard on another computer

For someone who already has ns-3 installed and gets SHIELD from GitHub.
Only the live dashboard (`dashboard/app.py`) is needed: the trained model is
already in the repository (`agents/ckpt_v3/checkpoint_final.pt`), so there is
no training or evaluation to run.

SHIELD was developed on **ns-3-dev** (version 3.48 plus a few commits). An
older ns-3-dev checkout may not compile it: update it first with
`cd ~/Documents/ns-3-dev && git pull`. macOS or Linux; on Windows use WSL2.

## 1. Get the code

```bash
git clone https://github.com/Naveenkharel/SHIELD.git ~/SHIELD
```
(or `cd ~/SHIELD && git pull` if you already have it)

## 2. Connect SHIELD to your ns-3 and build it

Replace `~/Documents/ns-3-dev` with the folder where your ns-3-dev is, if it is elsewhere (the one that contains
the `./ns3` script):

```bash
cd ~/SHIELD && NS3_ROOT=~/Documents/ns-3-dev ./scripts/link_sim.sh
```
```bash
cd ~/Documents/ns-3-dev && ./ns3 build tcp_bridge_server
```

The first command puts shortcuts to SHIELD's simulator code inside ns-3's
`scratch/` folder; the second compiles it.

Find the name of the program it built (it depends on the ns-3 version):

```bash
ls ~/Documents/ns-3-dev/build/scratch/ | grep tcp_bridge_server
```

With ns-3-dev it is `ns3-dev-tcp_bridge_server-optimized` (optimized build)
or `ns3-dev-tcp_bridge_server-default` (default build).

## 3. Install the Python packages

```bash
cd ~/SHIELD && python3 -m venv venv && venv/bin/pip install -r requirements-dashboard.txt
```

(Only Flask, NumPy and PyTorch.)

## 4. Run the dashboard

If your ns-3-dev is in `~/Documents/ns-3-dev` and built as optimized, no
setting is needed:

```bash
cd ~/SHIELD/dashboard && ../venv/bin/python app.py
```

Otherwise set `BIN` to the full path of the program from step 2:

```bash
cd ~/SHIELD/dashboard && BIN=~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-default ../venv/bin/python app.py
```

Open **http://localhost:5050**. Ctrl-C stops the dashboard and its two
simulations.

## If something goes wrong

| Problem | Fix |
|---|---|
| `FileNotFoundError` for `tcp_bridge_server` | `BIN` is wrong or not set: use the exact path from step 2. |
| `Address already in use` | An old dashboard is still running: `pkill -f tcp_bridge_server`, then try again. |
| `ModuleNotFoundError: flask` / `torch` | Start it with `../venv/bin/python`, not plain `python3`. |
| Compile errors in `scratch/shield/...` | Update ns-3-dev (`git pull` in its folder), then build again. |
| `checkpoint_final.pt` missing | Pull again: the model must be in `agents/ckpt_v3/`. |
