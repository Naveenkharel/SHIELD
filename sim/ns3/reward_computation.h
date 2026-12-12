#ifndef REWARD_COMPUTATION_H
#define REWARD_COMPUTATION_H

// Builds RewardInputs from this window's ground-truth counters and the
// telemetry stress flags, then evaluates reward_math.h.

#include "ns3/core-module.h"

#include "defense_state.h"
#include "nsfnet-topology.h"
#include "reward_math.h"
#include "telemetry_collector.h"

#include <vector>

namespace ns3 {

inline RewardBreakdown ComputeReward(const Topology& topo,
                                     const std::vector<Action>& actions,
                                     const std::vector<std::vector<double>>& obs,
                                     double victimCapacityPkts)
{
    RewardInputs in;
    in.legitSentBytes = static_cast<double>(g_window.legitSentBytes);
    in.legitDelivBytes = static_cast<double>(g_window.legitDelivBytes);
    in.attackDelivPkts = static_cast<double>(g_window.attackDelivPkts);
    in.legitSentPkts = static_cast<double>(g_window.legitSentPkts);
    in.legitEnfDropPkts = static_cast<double>(g_window.legitEnfDrops);
    in.routeChanges = static_cast<double>(g_routeChangesThisStep);
    in.victimCapacityPkts = victimCapacityPkts;
    in.actions = actions;

    double q = 0.0;
    for (const auto& row : obs)
        q += row[0];
    in.meanQueue = obs.empty() ? 0.0 : q / obs.size();

    // Filtering is justified by stress at the router itself.  Rerouting is
    // justified by congestion at the router OR at a neighbour (the link it
    // is steering around).
    in.stressed.resize(topo.nodes.GetN());
    for (uint32_t i = 0; i < topo.nodes.GetN(); ++i)
    {
        bool s = RouterStressed(i);
        if (!s && i < actions.size() && actions[i] == Action::REROUTE)
        {
            for (const auto& nb : topo.neighborMap.at(i))
                s = s || RouterStressed(nb.neighborId);
        }
        in.stressed[i] = s;
    }

    return ComputeRewardFromInputs(in);
}

} // namespace ns3
#endif
