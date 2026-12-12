#ifndef TELEMETRY_COLLECTOR_H
#define TELEMETRY_COLLECTOR_H

// ===================================================================
// Telemetry (proposal 4.5 - 4.7).
//
// Observation per router (14 x 12, all in [0,1], LABEL-FREE):
//   0 queue length          (fraction of the router's qdisc capacity)
//   1 queue growth          (0.5 = no change)
//   2 packet arrival rate   (fraction of max plausible rate)
//   3 severity              (suspicious pkts/s toward the target /
//                            path capacity / 1.5)
//   4 flow concentration    (Herfindahl)
//   5 composite anomaly     (max positive z of arrival / queue vs the
//                            router's own attack-free baseline, /10)
//   6 queue on the link toward the target   7 utilisation of that link
//   8 best detour capacity / normal link capacity
//   9 max neighbour queue   10 own reroute in force   11 hops to target / 5
//
// Also maintained (NOT observations):
//   * per-router z-scores -> "stressed" flag for the false-positive
//     penalty in the reward (proposal 4.9.3)
//   * ground-truth delivery counters (LocalDeliver trace)
//   * per-link attack / legit packet counts (packet-level path evidence)
// ===================================================================

#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/traffic-control-module.h"
#include "ns3/ipv4-header.h"

#include "nsfnet-topology.h"
#include "action-enforcer.h"
#include "packet_class.h"
#include "defense_state.h"

#include <vector>
#include <map>
#include <cmath>
#include <algorithm>
#include <iostream>
#include <iomanip>
#include <utility>

namespace ns3 {

constexpr uint32_t ASSUMED_AVG_PACKET_SIZE_BITS = 8000;
constexpr uint32_t ASSUMED_MAX_CONCURRENT_FLOWS = 20;
constexpr double TELEMETRY_WINDOW_SEC = 0.1;

// Baseline windows (100 ms each): 6..25 = t 0.5 - 2.5 s, before any attack.
constexpr uint32_t BASE_FIRST_WINDOW = 6;
constexpr uint32_t BASE_LAST_WINDOW = 25;

struct RouterTelemetryState
{
    std::map<uint64_t, uint32_t> flowPacketCounts;
    uint32_t totalPacketsInWindow = 0;
    uint32_t queueAtWindowStart = 0;

    uint32_t windowCount = 0;
    Welford baseArrival;
    Welford baseQueue;
    double zArrival = 0.0;
    double zQueue = 0.0;
};

static std::vector<RouterTelemetryState> g_telemetryState;
static std::vector<double> g_maxPlausiblePacketsPerWindow;
static std::vector<uint32_t> g_nodeQueueCapacity;
static std::vector<uint64_t> g_attackRxByNode;
static std::map<std::pair<uint32_t, uint32_t>, uint32_t> g_interfaceToNeighbor;

// z-score threshold for "this router is under stress" (proposal 4.9.3:
// aggressive action while within 1 sigma of normal = false positive).
constexpr double STRESS_Z = 1.0;

inline bool RouterStressed(uint32_t i)
{
    if (i >= g_telemetryState.size())
        return false;
    const auto& t = g_telemetryState[i];
    return t.zArrival > STRESS_Z || t.zQueue > STRESS_Z;
}

static inline uint32_t QdiscOccupancy(Ptr<QueueDisc> q)
{
    Ptr<ActionEnforcingQueueDisc> a = DynamicCast<ActionEnforcingQueueDisc>(q);
    return a ? a->GetQueueLength() : q->GetNPackets();
}

inline uint32_t RouterQueueOccupancy(Ptr<Node> node)
{
    uint32_t total = 0;
    Ptr<TrafficControlLayer> tc = node->GetObject<TrafficControlLayer>();
    for (uint32_t d = 0; d < node->GetNDevices(); ++d)
    {
        Ptr<NetDevice> dev = node->GetDevice(d);
        if (!DynamicCast<PointToPointNetDevice>(dev))
            continue;
        Ptr<QueueDisc> q = tc->GetRootQueueDiscOnDevice(dev);
        if (q)
            total += QdiscOccupancy(q);
    }
    return total;
}

// ---------------- trace callbacks ----------------

static void Ipv4RxCallback(Ptr<const Packet> packet, Ptr<Ipv4> ipv4, uint32_t interface)
{
    uint32_t nodeId = ipv4->GetObject<Node>()->GetId();
    if (nodeId >= g_telemetryState.size())
        return;

    Ipv4Header ipHeader;
    packet->PeekHeader(ipHeader);
    const uint64_t flow = MakeFlowKey(ipHeader.GetSource(), ipHeader.GetDestination());

    g_telemetryState[nodeId].flowPacketCounts[flow]++;
    g_telemetryState[nodeId].totalPacketsInWindow++;
    DefenseOnRx(nodeId);
    // Arrived over a router-to-router link (not a host/customer port)?
    if (nodeId < N_ROUTERS && g_interfaceToNeighbor.count({nodeId, interface}))
        g_defense[nodeId].transitFlows.insert(flow);

    if (ClassifyPacket(packet) == PktClass::ATTACK && nodeId < g_attackRxByNode.size())
        g_attackRxByNode[nodeId]++;
}

static void Ipv4TxPathCallback(Ptr<const Packet> packet, Ptr<Ipv4> ipv4, uint32_t interface)
{
    uint32_t nodeId = ipv4->GetObject<Node>()->GetId();
    auto it = g_interfaceToNeighbor.find({nodeId, interface});
    if (it == g_interfaceToNeighbor.end())
        return;
    g_txBytesByLink[{nodeId, it->second}] += packet->GetSize();

    const PktClass cls = ClassifyPacket(packet);
    if (cls == PktClass::OTHER)
        return;

    if (cls == PktClass::ATTACK)
    {
        g_attackTxByLink[{nodeId, it->second}]++;
        return;
    }
    g_legitTxByLink[{nodeId, it->second}]++;

    Ipv4Header h;
    if (packet->PeekHeader(h) && g_targetAddrs.count(h.GetDestination().Get()))
        g_legitToTargetTxByLink[{nodeId, it->second}]++;
}

static void LocalDeliverCallback(uint32_t nodeId, const Ipv4Header&,
                                 Ptr<const Packet> packet, uint32_t)
{
    AttackTag tag;
    if (!packet->FindFirstMatchingByteTag(tag))
        return;

    if (tag.IsAttack())
    {
        if (nodeId == g_targetNode)
            g_window.attackDelivPkts++;
        return;
    }

    // LocalDeliver sees the UDP header (8 B); the app counted payload only.
    const uint32_t size = packet->GetSize();
    const uint32_t bytes = size > 8 ? size - 8 : size;
    g_window.legitDelivPkts++;
    g_window.legitDelivBytes += bytes;
    g_window.legitDelaySum += (Simulator::Now() - tag.GetSendTime()).GetSeconds();
    if (nodeId == g_targetNode)
        g_window.legitToTargetDeliv += bytes;
}

// ---------------- initialisation ----------------

inline void InitializeTelemetry(const Topology& topo)
{
    const uint32_t nNodes = topo.nodes.GetN();

    g_telemetryState.assign(nNodes, RouterTelemetryState{});
    g_maxPlausiblePacketsPerWindow.assign(nNodes, 0.0);
    g_nodeQueueCapacity.assign(nNodes, 0);
    g_attackRxByNode.assign(nNodes, 0);
    g_interfaceToNeighbor.clear();
    g_ipToNodeId.clear();

    for (const auto& entry : topo.neighborMap)
        for (const auto& nb : entry.second)
            g_interfaceToNeighbor[{entry.first, nb.interfaceIndex}] = nb.neighborId;

    for (uint32_t i = 0; i < nNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = topo.nodes.Get(i)->GetObject<Ipv4>();
        for (uint32_t ifc = 0; ifc < ipv4->GetNInterfaces(); ++ifc)
            for (uint32_t a = 0; a < ipv4->GetNAddresses(ifc); ++a)
                g_ipToNodeId[ipv4->GetAddress(ifc, a).GetLocal()] = i;
    }

    // ActionEnforcingQueueDisc on every backbone device
    for (uint32_t i = 0; i < nNodes; ++i)
    {
        Ptr<Node> node = topo.nodes.Get(i);
        for (uint32_t d = 0; d < node->GetNDevices(); ++d)
        {
            Ptr<NetDevice> dev = node->GetDevice(d);
            if (!DynamicCast<PointToPointNetDevice>(dev))
                continue;
            TrafficControlHelper un;
            un.Uninstall(dev);
            TrafficControlHelper tch;
            tch.SetRootQueueDisc("ns3::ActionEnforcingQueueDisc",
                                 "NodeId", UintegerValue(i));
            tch.Install(dev);
        }
    }

    for (uint32_t i = 0; i < nNodes; ++i)
    {
        Ptr<Node> node = topo.nodes.Get(i);
        Ptr<TrafficControlLayer> tc = node->GetObject<TrafficControlLayer>();
        uint32_t cap = 0;
        double bps = 0.0;
        for (uint32_t d = 0; d < node->GetNDevices(); ++d)
        {
            Ptr<NetDevice> dev = node->GetDevice(d);
            if (!DynamicCast<PointToPointNetDevice>(dev))
                continue;
            Ptr<QueueDisc> q = tc->GetRootQueueDiscOnDevice(dev);
            if (q)
                cap += q->GetMaxSize().GetValue();
            DataRateValue v;
            dev->GetAttribute("DataRate", v);
            bps += v.Get().GetBitRate();
        }
        g_nodeQueueCapacity[i] = cap;
        g_maxPlausiblePacketsPerWindow[i] =
            bps / ASSUMED_AVG_PACKET_SIZE_BITS * TELEMETRY_WINDOW_SEC;
    }

    for (uint32_t i = 0; i < nNodes; ++i)
    {
        Ptr<Ipv4> ipv4 = topo.nodes.Get(i)->GetObject<Ipv4>();
        ipv4->TraceConnectWithoutContext("Rx", MakeCallback(&Ipv4RxCallback));
        ipv4->TraceConnectWithoutContext("Tx", MakeCallback(&Ipv4TxPathCallback));
        ipv4->TraceConnectWithoutContext(
            "LocalDeliver", MakeBoundCallback(&LocalDeliverCallback, i));
        g_telemetryState[i].queueAtWindowStart = RouterQueueOccupancy(topo.nodes.Get(i));
    }
}

// ---------------- path trace ----------------

inline void PrintAttackPathTrace(uint32_t entryRouter, uint32_t targetRouter)
{
    std::cout << "\n========== ATTACK PATH TRACE ==========\n"
              << "[PathTrace] Entry: " << entryRouter
              << " | Target: " << targetRouter << "\n"
              << "[PathTrace] Attack transmissions by link:\n";

    if (g_attackTxByLink.empty())
        std::cout << "  No attack transmissions recorded.\n";
    for (const auto& l : g_attackTxByLink)
        if (l.second)
            std::cout << "  Router " << l.first.first << " -> Router "
                      << l.first.second << " : " << l.second << " packets\n";

    std::cout << "[PathTrace] Attack packets received by routers:\n";
    for (uint32_t i = 0; i < g_attackRxByNode.size(); ++i)
        if (g_attackRxByNode[i])
            std::cout << "  Router " << i << " : " << g_attackRxByNode[i] << " packets\n";

    std::cout << "[PathTrace] Attack packets received at target " << targetRouter
              << ": " << (targetRouter < g_attackRxByNode.size()
                              ? g_attackRxByNode[targetRouter] : 0)
              << "\n=======================================\n" << std::endl;
}

// ---------------- observation ----------------

inline std::vector<std::vector<double>> ComputeObservation(const Topology& topo)
{
    const uint32_t nNodes = topo.nodes.GetN();
    std::vector<std::vector<double>> obs(nNodes, std::vector<double>(12, 0.0));

    for (uint32_t i = 0; i < nNodes; ++i)
    {
        RouterTelemetryState& ts = g_telemetryState[i];
        const uint32_t currentQueue = RouterQueueOccupancy(topo.nodes.Get(i));
        const uint32_t capacity = g_nodeQueueCapacity[i];
        const uint32_t totalPkts = ts.totalPacketsInWindow;

        double qlen = capacity ? std::min(1.0, double(currentQueue) / capacity) : 0.0;
        double growth = capacity
            ? std::min(1.0, std::max(0.0, (double(currentQueue) - ts.queueAtWindowStart
                                           + capacity) / (2.0 * capacity)))
            : 0.5;
        double arrival = g_maxPlausiblePacketsPerWindow[i] > 0
            ? std::min(1.0, totalPkts / g_maxPlausiblePacketsPerWindow[i]) : 0.0;

        double entropy = 0.0, hhi = 0.0;
        if (totalPkts > 0)
        {
            for (const auto& kv : ts.flowPacketCounts)
            {
                double p = double(kv.second) / totalPkts;
                entropy -= p * std::log2(p);
                hhi += p * p;
            }
            entropy = std::min(1.0, entropy / std::log2(double(ASSUMED_MAX_CONCURRENT_FLOWS)));
        }

        // Label-free baseline + z-scores (proposal 4.6 / 4.7)
        ts.windowCount++;
        if (ts.windowCount >= BASE_FIRST_WINDOW && ts.windowCount <= BASE_LAST_WINDOW)
        {
            ts.baseArrival.Add(arrival);
            ts.baseQueue.Add(qlen);
        }
        ts.zArrival = ts.zQueue = 0.0;
        if (ts.windowCount > BASE_LAST_WINDOW)
        {
            const double sa = ts.baseArrival.Sigma() + 0.002;   // floor avoids /0
            const double sq = ts.baseQueue.Sigma() + 0.002;
            ts.zArrival = (arrival - ts.baseArrival.mean) / sa;
            ts.zQueue = (qlen - ts.baseQueue.mean) / sq;
        }
        const double zMax = std::max(0.0, std::max(ts.zArrival, ts.zQueue));

        obs[i][0] = qlen;
        obs[i][1] = growth;
        obs[i][2] = arrival;
        // 3: severity -- suspicious traffic toward the protected target as a
        //    fraction of this router's path capacity to it (1.0 = 150%).
        //    Measured before enforcement, so it stays steady while this
        //    router filters; downstream routers see what is left.
        //    (Replaces flow entropy, which duplicated HHI.)
        (void)entropy;
        {
            double susp = 0.0;
            const RouterDefense& d = g_defense[i];
            for (uint64_t f : d.suspicious)
            {
                // flow key = (src node key << 32) | dst node key
                if (static_cast<uint32_t>(f & 0xffffffffULL) != g_targetNode)
                    continue;
                auto it = d.flowScore.find(f);
                if (it != d.flowScore.end())
                    susp += it->second / FAST_TICK_SEC;   // packets per second
            }
            const double cap = g_pathCapacityPkts[i];
            obs[i][3] = cap > 0 ? std::min(1.0, susp / cap / 1.5) : 0.0;
        }
        obs[i][4] = hhi;
        obs[i][5] = std::min(1.0, zMax / 10.0);   // z = 10 -> 1.0

        ts.flowPacketCounts.clear();
        ts.totalPacketsInWindow = 0;
        ts.queueAtWindowStart = currentQueue;
    }

    // Routing-aware features (what Reroute needs to decide):
    //   6  queue on the device toward the next hop to the target
    //   7  utilisation of that link over the last window
    //   8  best-detour capacity / normal link capacity (0 = no detour)
    //   9  max queue among neighbours
    //   10 1 if this router's own reroute is in force
    //   11 hops to the target / 5 (0 at the target itself)
    const double now = Simulator::Now().GetSeconds();
    const double dt = now - g_prevObsTime;
    for (uint32_t i = 0; i < nNodes; ++i)
    {
        auto it = topo.neighborMap.find(i);
        if (it == topo.neighborMap.end())
            continue;

        const uint32_t nh = i < g_obsNextHop.size() ? g_obsNextHop[i] : UINT32_MAX;
        for (const auto& nb : it->second)
        {
            if (nb.neighborId != nh)
                continue;
            Ptr<TrafficControlLayer> tc = topo.nodes.Get(i)->GetObject<TrafficControlLayer>();
            Ptr<QueueDisc> q = tc ? tc->GetRootQueueDiscOnDevice(nb.localDevice) : nullptr;
            if (q)
                obs[i][6] = std::min(1.0, QdiscOccupancy(q) / 1000.0);
            DataRateValue rate;
            nb.localDevice->GetAttribute("DataRate", rate);
            const auto key = std::make_pair(i, nh);
            const uint64_t bytes = g_txBytesByLink[key];
            const uint64_t prev = g_prevTxBytesByLink[key];
            if (dt > 0 && rate.Get().GetBitRate() > 0)
                obs[i][7] = std::min(1.0, (bytes - prev) * 8.0 / (dt * rate.Get().GetBitRate()));
        }
        obs[i][8] = i < g_detourRatio.size() ? g_detourRatio[i] : 0.0;

        double maxQ = 0.0;
        for (const auto& nb : it->second)
            maxQ = std::max(maxQ, obs[nb.neighborId][0]);
        obs[i][9] = maxQ;
        obs[i][10] = i < g_rerouteActive.size() ? g_rerouteActive[i] : 0.0;
        obs[i][11] = i < g_hopsToTarget.size() ? std::min(1.0, g_hopsToTarget[i] / 5.0) : 0.0;
    }
    g_prevTxBytesByLink = g_txBytesByLink;
    g_prevObsTime = now;

    return obs;
}

} // namespace ns3

#endif
