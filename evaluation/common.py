"""Shared helpers for the evaluation scripts.

Every job runs against its OWN freshly started ns-3 bridge server, so
  * jobs can run in parallel on different ports, and
  * two policies started with the same SHIELD_RUN (and same settings) face
    exactly the same sequence of scenarios -> paired comparisons.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "agents"))

DEFAULT_BIN = os.environ.get("BIN", os.path.expanduser(
    "~/Documents/ns-3-dev/build/scratch/ns3-dev-tcp_bridge_server-optimized"))
DEFAULT_CKPT = os.path.join(HERE, "..", "agents", "ckpt_v3", "checkpoint_final.pt")
# The three independently trained models (training seeds 1, 2, 3).  Model 1
# (ckpt_v3) is the one the dashboard, SHAP and the single-model studies use.
MODEL_CKPTS = {
    1: DEFAULT_CKPT,
    2: os.path.join(HERE, "..", "agents", "ckpt_v3_seed2", "checkpoint_final.pt"),
    3: os.path.join(HERE, "..", "agents", "ckpt_v3_seed3", "checkpoint_final.pt"),
}
PATTERN_NAMES = {0: "constant", 1: "pulsing", 2: "ramp"}
RESULTS = os.path.join(HERE, "results")

METRICS = ["detection_rate", "false_positive_rate", "survival", "legit_delivered",
           "attack_reached", "legit_delay_ms", "mttd_fast_ms", "mtt_marl_ms"]


def start_server(bin_path, port, env_extra, log_path):
    env = dict(os.environ, **{k: str(v) for k, v in env_extra.items()})
    f = open(log_path, "w")
    p = subprocess.Popen([bin_path, "--port", str(port)], stdout=f,
                         stderr=subprocess.STDOUT, env=env)
    for _ in range(120):
        time.sleep(0.25)
        with open(log_path) as g:
            if "listening on port" in g.read():
                return p
        if p.poll() is not None:
            break
    p.kill()
    raise RuntimeError(f"server on port {port} did not start, see {log_path}")


def make_policy(name, ckpt):
    import eval as ev
    if name == "qmix":
        return ev.load_qmix_policy(ckpt)
    return {"none": ev.policy_none, "ratelimit": ev.policy_ratelimit,
            "threshold": ev.policy_threshold, "drop": ev.policy_all_drop,
            "random": ev.policy_random}[name]


def run_job(job):
    """job: dict(name, policy, port, env, episodes, flavors, scenario, bin, ckpt).
    Returns a list of per-episode dicts."""
    import eval as ev
    from tcp_env_client import TCPEnvClient

    os.makedirs(os.path.join(RESULTS, "logs"), exist_ok=True)
    tag = job["policy"] + (f"_m{job['model']}" if job.get("model") else "")
    log = os.path.join(RESULTS, "logs", f"{job['name']}_{tag}.server.log")
    srv = start_server(job.get("bin", DEFAULT_BIN), job["port"], job.get("env", {}), log)
    rows = []
    try:
        policy = make_policy(job["policy"], job.get("ckpt", DEFAULT_CKPT))
        env = TCPEnvClient("localhost", job["port"])
        for ep in range(job["episodes"]):
            total, steps, counts, s = ev.run_episode(env, policy, job["flavors"], job["scenario"])
            row = dict(job=job["name"], policy=job["policy"], episode=ep + 1,
                       reward=total, attack=int(bool(s.get("attack"))),
                       flash=int(bool(s.get("flash"))), flavor=s.get("flavor"),
                       entry=s.get("entry"), target=s.get("target"),
                       intensity=s.get("intensity"), pattern=s.get("pattern", 0),
                       model=job.get("model", ""))
            for i, a in enumerate(ev.ACTION_NAMES):
                row[a] = int(counts[i])
            for m in METRICS:
                row[m] = s.get(m)
            rows.append(row)
        env.close()
    finally:
        srv.kill()
        srv.wait()
    return rows


def run_parallel(jobs, workers=6, base_port=9300):
    """Run jobs in parallel worker processes, each on its own port."""
    import multiprocessing as mp
    for i, j in enumerate(jobs):
        j["port"] = base_port + i
    ctx = mp.get_context("spawn")
    with ctx.Pool(workers) as pool:
        out = []
        for k, rows in enumerate(pool.imap_unordered(run_job, jobs)):
            out.extend(rows)
            print(f"  finished {k + 1}/{len(jobs)} jobs", flush=True)
    return out


def write_csv(rows, path):
    import csv
    if not rows:
        return
    cols = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def mean_metric(rows, m, attack_only=False):
    import numpy as np
    vals = []
    for r in rows:
        v = r.get(m)
        if v is None or v == "":
            continue
        v = float(v)
        if m.startswith("mtt") and v < 0:
            continue
        if (attack_only or m in ("survival", "attack_reached", "detection_rate")) and not r["attack"]:
            continue
        vals.append(v)
    return float(np.mean(vals)) if vals else float("nan")
