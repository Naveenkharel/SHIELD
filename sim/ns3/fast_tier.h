#ifndef FAST_TIER_H
#define FAST_TIER_H

// ===================================================================
// Two-tier defense, fast tier (proposal 4.8.1).  Runs every 10 ms.
//
// Per router, each tick:
//   1. Update smoothed per-flow arrival counts and the suspicious
//      (heavy-hitter) flow set used by Rate-limit / Throttle / Drop.
//   2. During t in [0.5, 2.9] s (attack-free), learn mu / sigma of the
//      10 ms arrival count and queue growth.
//   3. Afterwards, a sample is anomalous if arrival > mu + 3 sigma OR
//      queue growth > mu + 3 sigma.  Two consecutive anomalous samples
//      while the router's MARL action is Allow -> ENGAGED: suspicious
//      flows rate-limited to 50% immediately.
//   4. At the next MARL step (<= 100 ms later) ENGAGED -> DEFERRED: MARL
//      has final authority.  The fast tier re-arms only after 100 ms of
//      normal samples, so it never fights a MARL decision.
// ===================================================================

#include "defense_state.h"
#include "telemetry_collector.h"
#include "enforcement_state.h"
#include "shield_verbose.h"

#include <algorithm>
#include <vector>

namespace ns3 {

inline void FastTierTick(const Topology* topo, Time episodeEnd)
{
    const double now = Simulator::Now().GetSeconds();
    const uint32_t n = std::min<uint32_t>(topo->nodes.GetN(), N_ROUTERS);

    for (uint32_t r = 0; r < n; ++r)
    {
        RouterDefense& d = g_defense[r];

        // ---- 1. heavy-hitter flows ----
        for (auto it = d.flowScore.begin(); it != d.flowScore.end();)
        {
            it->second *= (1.0 - FLOW_EWMA);
            if (it->second < 0.05 && d.tickFlows.count(it->first) == 0)
                it = d.flowScore.erase(it);
            else
                ++it;
        }
        double egressTotal = 0.0;
        for (const auto& kv : d.tickFlows)
        {
            d.flowScore[kv.first] += FLOW_EWMA * kv.second;
            egressTotal += kv.second;
        }
        d.totalScore = (1.0 - FLOW_EWMA) * d.totalScore + FLOW_EWMA * egressTotal;

        d.suspicious.clear();
        if (now >= FAST_BASE_START && now <= FAST_BASE_END)
        {
            for (const auto& kv : d.flowScore)
            {
                double& p = d.flowProfile[kv.first];
                p = std::max(p, kv.second);
            }
        }
        else if (now > FAST_BASE_END)
        {
            if (now < g_routeGraceUntil)
            {
                for (const auto& kv : d.flowScore)
                {
                    if (!d.transitFlows.count(kv.first))
                        continue;
                    double& p = d.flowProfile[kv.first];
                    p = std::max(p, kv.second);
                }
            }
            for (const auto& kv : d.flowScore)
            {
                if (kv.second < SUSPICIOUS_MIN_PKT ||
                    kv.second < SUSPICIOUS_SHARE * d.totalScore)
                    continue;
                auto p = d.flowProfile.find(kv.first);
                const double base = p == d.flowProfile.end() ? 0.0 : p->second;
                if (kv.second > FLOW_SURGE * base)
                    d.suspicious.insert(kv.first);
            }
        }

        // ---- 2/3. baseline + anomaly ----
        const uint32_t queue = RouterQueueOccupancy(topo->nodes.Get(r));
        const double arrivals = d.tickArrivals;
        const double growth = double(queue) - double(d.lastQueue);

        if (now >= FAST_BASE_START && now <= FAST_BASE_END)
        {
            d.baseArrival.Add(arrivals);
            d.baseGrowth.Add(growth);
        }
        else if (now > FAST_BASE_END && d.baseArrival.n > 10)
        {
            // sigma floors keep a perfectly flat baseline from firing on
            // a single extra packet
            const double sa = std::max(d.baseArrival.Sigma(), 1.0);
            const double sg = std::max(d.baseGrowth.Sigma(), 1.0);
            const bool anomalous =
                arrivals > d.baseArrival.mean + FAST_K_SIGMA * sa ||
                growth > d.baseGrowth.mean + FAST_K_SIGMA * sg;

            switch (d.state)
            {
            case FastState::IDLE:
                d.consecAnomalous = anomalous ? d.consecAnomalous + 1 : 0;
                if (d.consecAnomalous >= FAST_CONSEC)
                {
                    d.consecAnomalous = 0;
                    if (g_fastTierEnabled && g_enforcementState[r] == 0)
                    {
                        d.state = FastState::ENGAGED;
                        d.firedThisWindow = true;
                        g_fastTierTriggers++;
                        if (g_firstFastTierTime < 0.0)
                            g_firstFastTierTime = now;
                        ShieldOut() << "[FastTier] t=" << now << " router " << r
                                    << " ENGAGED (arr=" << arrivals << " mu="
                                    << d.baseArrival.mean << ")" << std::endl;
                    }
                    else
                    {
                        // MARL is already acting here: stay out.
                        d.state = FastState::DEFERRED;
                    }
                }
                break;

            case FastState::ENGAGED:
                break;   // released by FastTierOnMarlStep()

            case FastState::DEFERRED:
                d.consecNormal = anomalous ? 0 : d.consecNormal + 1;
                if (d.consecNormal >= FAST_CLEAR_TICKS)
                {
                    d.consecNormal = 0;
                    d.state = FastState::IDLE;
                }
                break;
            }
        }

        d.tickArrivals = 0;
        d.tickFlows.clear();
        d.lastQueue = queue;
    }

    if (Simulator::Now() + Seconds(FAST_TICK_SEC) <= episodeEnd)
        Simulator::Schedule(Seconds(FAST_TICK_SEC), &FastTierTick, topo, episodeEnd);
}

// Called at every MARL decision: MARL takes over from the fast tier.
// Returns how many routers were ENGAGED.
inline uint32_t FastTierOnMarlStep()
{
    uint32_t engaged = 0;
    for (auto& d : g_defense)
    {
        if (d.state == FastState::ENGAGED)
        {
            d.state = FastState::DEFERRED;
            d.consecNormal = 0;
            engaged++;
        }
        d.firedThisWindow = false;
    }
    return engaged;
}

} // namespace ns3

#endif
