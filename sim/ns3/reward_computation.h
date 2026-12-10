#ifndef REWARD_COMPUTATION_H
#define REWARD_COMPUTATION_H

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/traffic-control-module.h"
#include "ns3/queue-disc.h"
#include "reward_utils.h"
#include "nsfnet-topology.h"
#include "reward_math.h"      // Action, RouterRewardState, weights, formula
#include "packet_class.h"      // BENIGN / ATTACK / OTHER

#include <vector>
#include <cstdint>
#include <iostream>

namespace ns3 {

// Set to true to print one [RewardDbg] line per step.
constexpr bool REWARD_DEBUG = false;

static std::vector<RouterRewardState> g_rewardState;

static void DropCallback(uint32_t nodeId, Ptr<const QueueDiscItem> item)
{
    if (nodeId >= g_rewardState.size()) return;
    switch (ClassifyPacket(item->GetPacket()))
    {
    case PktClass::ATTACK: g_rewardState[nodeId].attackDropped++; break;
    case PktClass::BENIGN: g_rewardState[nodeId].legitDropped++;  break;
    default: break;   // untagged replies (ICMP unreachable, RST) are not counted
    }
}

// Must be called AFTER InitializeTelemetry() and after all qdiscs exist.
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

// Returns the team reward for the window that just ended, then clears counters.
inline double ComputeReward(const Topology& topo,
                            const std::vector<Action>& actions)
{
    RewardBreakdown b = ComputeRewardFromCounters(g_rewardState, actions);

    if (REWARD_DEBUG)
    {
        uint32_t sL = 0, sA = 0;
        for (const auto& s : g_rewardState) { sL += s.arrivedLegit; sA += s.arrivedAttack; }
        std::cout << "[RewardDbg] t=" << Simulator::Now().GetSeconds()
                  << " legitArr=" << sL << " attackArr=" << sA
                  << " legitFrac=" << b.legitFrac << " reach=" << b.reach
                  << " waste=" << b.waste << " reward=" << b.reward << std::endl;

        // Per-router attack accounting: which routers carry the attack, how much
        // they received, forwarded, and dropped (enforcement OR queue overflow).
        std::cout << "[RewardAtk] t=" << Simulator::Now().GetSeconds();
        bool any = false;
        for (uint32_t i = 0; i < g_rewardState.size(); ++i)
        {
            const RouterRewardState& s = g_rewardState[i];
            if (s.arrivedAttack == 0) continue;
            any = true;
            std::cout << " r" << i << "[arr=" << s.arrivedAttack << " fwd=" << s.attackForwarded
                      << " drop=" << s.attackDropped << " legitArr=" << s.arrivedLegit
                      << " legitDrop=" << s.legitDropped << "]";
        }
        if (!any) std::cout << " (no router counted any attack packet)";
        std::cout << std::endl;
    }

    for (auto& s : g_rewardState) s = RouterRewardState{};
    (void)topo;
    return b.reward;
}

} // namespace ns3
#endif