#ifndef REWARD_COMPUTATION_H
#define REWARD_COMPUTATION_H

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/traffic-control-module.h"
#include "ns3/queue-disc.h"
#include "reward_utils.h"
#include "nsfnet-topology.h"

#include <vector>
#include <cstdint>
#include <iostream>

namespace ns3 {

enum class Action {
    NONE,
    RATE_LIMIT,
    THROTTLE,
    DROP,
    REROUTE
};

struct RouterRewardState
{
    uint32_t arrivedLegit    = 0;
    uint32_t arrivedAttack   = 0;
    uint32_t legitDropped    = 0;
    uint32_t attackDropped   = 0;
    uint32_t legitForwarded  = 0;
    uint32_t attackForwarded = 0;
};

static std::vector<RouterRewardState> g_rewardState;

// Callback fired by the QueueDisc "Drop" trace.
static void DropCallback(uint32_t nodeId, Ptr<const QueueDiscItem> item)
{
    if (nodeId >= g_rewardState.size()) return;
    if (IsAttackPacket(item->GetPacket()))
        g_rewardState[nodeId].attackDropped++;
    else
        g_rewardState[nodeId].legitDropped++;
}

inline void InitializeRewardState(const Topology& topo)
{
    uint32_t nNodes = topo.nodes.GetN();
    g_rewardState.assign(nNodes, RouterRewardState{});

    int hookedCount = 0;
    for (uint32_t i = 0; i < nNodes; ++i)
    {
        Ptr<Node> node = topo.nodes.Get(i);
        for (uint32_t dIdx = 0; dIdx < node->GetNDevices(); ++dIdx)
        {
            Ptr<NetDevice> dev = node->GetDevice(dIdx);
            Ptr<PointToPointNetDevice> p2pDev = DynamicCast<PointToPointNetDevice>(dev);
            if (!p2pDev) continue;

            Ptr<TrafficControlLayer> tcLayer = node->GetObject<TrafficControlLayer>();
            Ptr<QueueDisc> qdisc = tcLayer->GetRootQueueDiscOnDevice(dev);
            if (!qdisc) continue;

            qdisc->TraceConnectWithoutContext("Drop",
                MakeBoundCallback(&DropCallback, i));
            hookedCount++;
        }
    }

    std::cout << "[RewardInit] Hooked Drop traces on " << hookedCount
              << " qdiscs out of " << nNodes << " nodes" << std::endl;
}

constexpr double W_THROUGHPUT = 1.0;
constexpr double W_FP_PENALTY = 3.0;
constexpr double W_ATTACK     = 2.0;

inline double ComputeReward(const Topology& topo,
                            const std::vector<Action>& actions)
{
    double throughputReward = 0.0;
    int    loadedRouters    = 0;
    double fpPenaltyTotal   = 0.0;
    int    aggressiveRouters = 0;
    double attackPenalty    = 0.0;
    int    attackLoadedRouters = 0;

    uint32_t nNodes = topo.nodes.GetN();

    for (uint32_t i = 0; i < nNodes; ++i)
    {
        const RouterRewardState& s = g_rewardState[i];

        if (s.arrivedLegit > 0)
        {
            uint32_t success = (s.arrivedLegit >= s.legitDropped)
                                   ? s.arrivedLegit - s.legitDropped : 0;
            throughputReward += static_cast<double>(success) / s.arrivedLegit;
            loadedRouters++;
        }

        if (actions[i] != Action::NONE)
        {
            uint32_t total = s.arrivedLegit + s.arrivedAttack;
            if (total > 0)
                fpPenaltyTotal += static_cast<double>(s.arrivedLegit) / total;
            else
                fpPenaltyTotal += 1.0;
            aggressiveRouters++;
        }

        if (s.arrivedAttack > 0)
        {
            double frac = static_cast<double>(s.attackForwarded) / s.arrivedAttack;
            attackPenalty += frac;
            attackLoadedRouters++;
        }
    }

    double avgThroughput = (loadedRouters > 0)       ? throughputReward / loadedRouters       : 1.0;
    double avgFpPenalty  = (aggressiveRouters > 0)   ? fpPenaltyTotal   / aggressiveRouters   : 0.0;
    double avgAttack     = (attackLoadedRouters > 0) ? attackPenalty    / attackLoadedRouters : 0.0;

    double reward = W_THROUGHPUT * avgThroughput
                  - W_FP_PENALTY * avgFpPenalty
                  - W_ATTACK     * avgAttack;

    uint32_t sumLegit = 0, sumAttack = 0, sumLD = 0, sumAD = 0, sumLF = 0, sumAF = 0;
    for (uint32_t i = 0; i < nNodes; ++i) {
        sumLegit  += g_rewardState[i].arrivedLegit;
        sumAttack += g_rewardState[i].arrivedAttack;
        sumLD     += g_rewardState[i].legitDropped;
        sumAD     += g_rewardState[i].attackDropped;
        sumLF     += g_rewardState[i].legitForwarded;
        sumAF     += g_rewardState[i].attackForwarded;
    }
    std::cout << "[RewardDbg] t=" << Simulator::Now().GetSeconds()
              << " legit=" << sumLegit << " attack=" << sumAttack
              << " legitDrop=" << sumLD << " attackDrop=" << sumAD
              << " legitFwd=" << sumLF << " attackFwd=" << sumAF
              << " avgThr=" << avgThroughput
              << " fpPen=" << avgFpPenalty
              << " atkPen=" << avgAttack
              << " reward=" << reward << std::endl;

    for (uint32_t i = 0; i < nNodes; ++i)
        g_rewardState[i] = RouterRewardState{};

    return reward;
}

} // namespace ns3
#endif