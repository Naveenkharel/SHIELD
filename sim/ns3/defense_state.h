#ifndef DEFENSE_STATE_H
#define DEFENSE_STATE_H

// ===================================================================
// Shared, label-free defense state used by the queue disc (enforcement),
// the telemetry callbacks and the fast tier.
//
//   * Flow identity        : (source node, destination node) from the IP
//                            header only (no attack labels).
//   * Suspicious flows     : per-router heavy hitters, i.e. flows whose
//                            smoothed share of the router's arrivals is
//                            >= SUSPICIOUS_SHARE.  Rate-limit / Throttle /
//                            Drop act ONLY on these flows (proposal 4.9.2:
//                            "throttle suspicious flows", "drop the most
//                            suspicious flow").
//   * Fast tier (10 ms)    : proposal 4.8.1.  If arrival rate OR queue
//                            growth exceeds mu + 3 sigma for two consecutive
//                            10 ms samples, suspicious flows are immediately
//                            rate-limited to 50%.  It is a stop-gap: at the
//                            next 100 ms MARL decision the MARL action takes
//                            over and the fast tier stays out until the
//                            router's signals return to normal.
//   * Traffic counters     : ground-truth counters (labels used ONLY for
//                            reward and evaluation, never in observations).
// ===================================================================

#include "ns3/core-module.h"
#include "ns3/ipv4-address.h"

#include <array>
#include <cmath>
#include <cstdint>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ns3 {

constexpr uint32_t N_ROUTERS = 14;

// ------------------------------------------------------------------
// Flow keys
// ------------------------------------------------------------------

static std::map<Ipv4Address, uint32_t> g_ipToNodeId;

inline uint32_t AddrToNodeKey(Ipv4Address a)
{
    auto it = g_ipToNodeId.find(a);
    return it != g_ipToNodeId.end() ? it->second : (0x80000000u | a.Get());
}

inline uint64_t MakeFlowKey(Ipv4Address src, Ipv4Address dst)
{
    return (static_cast<uint64_t>(AddrToNodeKey(src)) << 32) |
           static_cast<uint64_t>(AddrToNodeKey(dst));
}

// ------------------------------------------------------------------
// Target (victim) addresses: used by reroute accounting.
// ------------------------------------------------------------------

static std::unordered_set<uint32_t> g_targetAddrs;   // Ipv4Address::Get()
static uint32_t g_targetNode = 0xFFFFFFFFu;

// Attack packets touched by a MARL (not fast-tier) mitigation this step;
// used for "mean time to MARL response".
static uint64_t g_marlMitigatedAttackThisWindow = 0;

// ------------------------------------------------------------------
// Ground-truth traffic counters (reward / evaluation only)
// ------------------------------------------------------------------

struct TrafficCounters
{
    // legit = BenignTrafficApp packets
    uint64_t legitSentPkts = 0, legitSentBytes = 0;
    uint64_t legitDelivPkts = 0, legitDelivBytes = 0;
    double   legitDelaySum = 0.0;          // seconds, delivered packets
    uint64_t legitToTargetSent = 0, legitToTargetDeliv = 0;   // bytes
    // attack
    uint64_t attackSentPkts = 0, attackDelivPkts = 0;
    // packets touched by a mitigation (counted once per packet)
    uint64_t attackMitigated = 0, legitMitigated = 0;
    // drops
    uint64_t attackEnfDrops = 0, legitEnfDrops = 0;     // enforcement
    uint64_t attackQueueDrops = 0, legitQueueDrops = 0; // overflow

    void Clear() { *this = TrafficCounters{}; }

    void Add(const TrafficCounters& o)
    {
        legitSentPkts += o.legitSentPkts;   legitSentBytes += o.legitSentBytes;
        legitDelivPkts += o.legitDelivPkts; legitDelivBytes += o.legitDelivBytes;
        legitDelaySum += o.legitDelaySum;
        legitToTargetSent += o.legitToTargetSent;
        legitToTargetDeliv += o.legitToTargetDeliv;
        attackSentPkts += o.attackSentPkts; attackDelivPkts += o.attackDelivPkts;
        attackMitigated += o.attackMitigated; legitMitigated += o.legitMitigated;
        attackEnfDrops += o.attackEnfDrops; legitEnfDrops += o.legitEnfDrops;
        attackQueueDrops += o.attackQueueDrops; legitQueueDrops += o.legitQueueDrops;
    }
};

static TrafficCounters g_window;    // reset every MARL step
static TrafficCounters g_episode;   // reset every episode

// Per-link packet counts for path evidence: (from, to) -> packets.
static std::map<std::pair<uint32_t, uint32_t>, uint64_t> g_attackTxByLink;
static std::map<std::pair<uint32_t, uint32_t>, uint64_t> g_legitTxByLink;
// Legit packets addressed to the target (the traffic rerouting serves).
static std::map<std::pair<uint32_t, uint32_t>, uint64_t> g_legitToTargetTxByLink;
// All bytes sent per link (any class): link utilisation for observations.
static std::map<std::pair<uint32_t, uint32_t>, uint64_t> g_txBytesByLink;
static std::map<std::pair<uint32_t, uint32_t>, uint64_t> g_prevTxBytesByLink;
static double g_prevObsTime = 0.0;

// Routing context for observations (label-free, from routing state):
//   g_obsNextHop[r]   next hop toward the target currently in force
//   g_detourRatio[r]  capacity of r's best detour / its normal link (<= 1)
//   g_hopsToTarget[r] shortest hop count to the target
static std::array<uint32_t, 14> g_obsNextHop;
static std::array<double, 14> g_detourRatio;
static std::array<int, 14> g_hopsToTarget;
// 1 while this router's own reroute is in force (its next hop differs from
// the normal one).  Without it a router cannot see that the detour is what
// keeps its link clear, and it flaps between Reroute and Allow.
static std::array<double, 14> g_rerouteActive;
static uint32_t g_routeChangesThisStep = 0;
// Bottleneck capacity of r's current path to the target, in MTU packets/s
// (the unit the reward's victim load uses).
static std::array<double, 14> g_pathCapacityPkts;

// ------------------------------------------------------------------
// Suspicious-flow detection + fast tier
// ------------------------------------------------------------------

constexpr double SUSPICIOUS_SHARE   = 0.10;   // >= 10% of router egress
constexpr double SUSPICIOUS_MIN_PKT = 3.0;    // per 10 ms (smoothed)
constexpr double FLOW_EWMA          = 0.5;    // weight of the newest tick
// Per-flow profile: a heavy flow is suspicious only if it is NEW since the
// baseline window or runs FLOW_SURGE x above the peak it showed there.
// Long-lived legit heavy hitters (present from the start) are left alone.
constexpr double FLOW_SURGE         = 1.5;
// After a route change, transit traffic (arriving over router-to-router
// links) shifts because routing moved it, not because an attacker started:
// for ROUTE_GRACE_SEC each router re-learns the profile of its transit
// flows instead of flagging them.  Flows entering from a host/customer port
// (where an attack enters the network) are never re-learned, so the entry
// router keeps flagging an attack whatever routing does.
constexpr double ROUTE_GRACE_SEC    = 0.3;
constexpr double FAST_TICK_SEC      = 0.010;
constexpr double FAST_BASE_START    = 0.5;    // baseline window [s]
constexpr double FAST_BASE_END      = 2.9;    // attacks start >= 3.0 s
constexpr double FAST_K_SIGMA       = 3.0;
constexpr int    FAST_CONSEC        = 2;
constexpr int    FAST_CLEAR_TICKS   = 10;     // 100 ms of normal => re-arm

enum class FastState : uint8_t { IDLE, ENGAGED, DEFERRED };

struct Welford
{
    uint64_t n = 0;
    double mean = 0.0, m2 = 0.0;
    void Add(double x)
    {
        ++n;
        double d = x - mean;
        mean += d / n;
        m2 += d * (x - mean);
    }
    double Sigma() const { return n > 1 ? std::sqrt(m2 / (n - 1)) : 0.0; }
};

struct RouterDefense
{
    // 10 ms tick counters (filled by the Rx trace)
    uint32_t tickArrivals = 0;
    std::unordered_map<uint64_t, uint32_t> tickFlows;

    // Smoothed per-flow arrival (packets per tick) and total
    std::unordered_map<uint64_t, double> flowScore;
    double totalScore = 0.0;
    std::unordered_set<uint64_t> suspicious;
    std::unordered_map<uint64_t, double> flowProfile;   // peak score in baseline
    std::unordered_set<uint64_t> transitFlows;           // seen arriving from a router

    // Fast-tier baseline and state
    Welford baseArrival, baseGrowth;
    int consecAnomalous = 0;
    int consecNormal = 0;
    FastState state = FastState::IDLE;
    uint32_t lastQueue = 0;
    bool firedThisWindow = false;
};

static std::array<RouterDefense, N_ROUTERS> g_defense;
static bool   g_fastTierEnabled = true;
static double g_firstFastTierTime = -1.0;   // MTTD (fast tier), seconds
static uint32_t g_fastTierTriggers = 0;
static double g_routeGraceUntil = -1.0;

// Called when the forwarding tree changes (reroute installed or removed).
inline void NotifyRouteChange(double now)
{
    g_routeGraceUntil = now + ROUTE_GRACE_SEC;
}

inline bool IsSuspicious(uint32_t router, uint64_t flow)
{
    return router < N_ROUTERS && g_defense[router].suspicious.count(flow) > 0;
}

inline void ResetDefenseState()
{
    for (auto& d : g_defense)
        d = RouterDefense{};
    g_firstFastTierTime = -1.0;
    g_routeGraceUntil = -1.0;
    g_fastTierTriggers = 0;
    g_window.Clear();
    g_episode.Clear();
    g_attackTxByLink.clear();
    g_legitTxByLink.clear();
    g_legitToTargetTxByLink.clear();
    g_txBytesByLink.clear();
    g_prevTxBytesByLink.clear();
    g_prevObsTime = 0.0;
    g_obsNextHop.fill(UINT32_MAX);
    g_detourRatio.fill(0.0);
    g_hopsToTarget.fill(0);
    g_rerouteActive.fill(0.0);
    g_routeChangesThisStep = 0;
    g_pathCapacityPkts.fill(0.0);
    g_targetAddrs.clear();
    g_targetNode = 0xFFFFFFFFu;
    g_marlMitigatedAttackThisWindow = 0;
}

// Rx trace: packet arrival rate (fast-tier anomaly signal).
inline void DefenseOnRx(uint32_t router)
{
    if (router < N_ROUTERS)
        g_defense[router].tickArrivals++;
}

// Egress (qdisc enqueue, before enforcement): per-flow counts for the
// heavy-hitter detector.  Egress sees transit AND locally originated
// flows.
inline void DefenseOnEgress(uint32_t router, uint64_t flow)
{
    if (router < N_ROUTERS)
        g_defense[router].tickFlows[flow]++;
}

} // namespace ns3

#endif
