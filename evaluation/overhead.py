#!/usr/bin/env python3
"""
Communication overhead of agent coordination (proposal 4.13.6).

At deployment each router agent needs only its own telemetry plus, from each
neighbour, its queue level and arrival rate (observation feature 9).  The
proposal budgets one message per neighbour every 100 ms:

    payload: queue level + arrival rate      = 2 x 32-bit float = 8 bytes
    headers: UDP 8 + IPv4 20 + PPP 2         = 30 bytes
    -> 38 bytes = 304 bits per message, 10 messages/s per link direction

    Overhead = bits for coordination / link capacity  (eq. 4.9)

Note: inside the simulator these neighbour values are read directly (no
packets are sent), so the overhead is computed analytically for the real
NSFNET link capacities rather than measured.

    cd ~/SHIELD/evaluation && ../naveenvirtual/bin/python overhead.py
Writes results/overhead.txt.
"""
import os

from common import RESULTS

# (a, b, capacity Mbps) -- sim/ns3/nsfnet-topology.h
EDGES = [(0, 1, 500), (0, 2, 1000), (0, 3, 500), (1, 2, 155), (1, 7, 100), (2, 5, 155),
         (3, 4, 1000), (3, 10, 100), (4, 5, 500), (4, 6, 500), (5, 8, 500), (5, 12, 155),
         (6, 7, 1000), (7, 9, 1000), (8, 9, 500), (9, 11, 1000), (9, 13, 1000),
         (10, 11, 500), (10, 13, 500), (11, 12, 1000), (12, 13, 1000)]
PAYLOAD_B, HEADER_B, RATE_HZ = 8, 30, 10


def main():
    bits = (PAYLOAD_B + HEADER_B) * 8
    bps = bits * RATE_HZ                     # per link direction
    deg = {}
    for a, b, _ in EDGES:
        deg[a] = deg.get(a, 0) + 1
        deg[b] = deg.get(b, 0) + 1
    rows = [(a, b, m, 100.0 * bps / (m * 1e6)) for a, b, m in EDGES]
    worst = max(rows, key=lambda r: r[3])
    total_bps = bps * 2 * len(EDGES)
    total_cap = sum(m for _, _, m in EDGES) * 1e6 * 2
    lines = [
        "Communication overhead of neighbour messages (proposal 4.13.6, eq. 4.9)",
        f"  message: {PAYLOAD_B} B payload (queue level + arrival rate) + {HEADER_B} B UDP/IPv4/PPP headers"
        f" = {bits} bits, every 100 ms to each neighbour",
        f"  per link direction: {bps} bit/s",
        f"  router degree: max {max(deg.values())} neighbours (proposal assumes k <= 3)",
        "",
        f"{'link':>8s} {'capacity':>10s} {'overhead':>10s}",
    ]
    for a, b, m, o in rows:
        lines.append(f"{a:>3d}-{b:<4d} {m:>7d} Mb {o:>9.4f}%")
    lines += ["",
              f"worst link: {worst[0]}-{worst[1]} ({worst[2]} Mbps) at {worst[3]:.4f}% of capacity",
              f"whole network: {total_bps / 1e3:.1f} kbit/s of coordination = "
              f"{100 * total_bps / total_cap:.5f}% of total link capacity",
              f"requirement: < 1% of link capacity -> {'met' if worst[3] < 1 else 'NOT met'}"]
    text = "\n".join(lines)
    print(text)
    os.makedirs(RESULTS, exist_ok=True)
    with open(os.path.join(RESULTS, "overhead.txt"), "w") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()
