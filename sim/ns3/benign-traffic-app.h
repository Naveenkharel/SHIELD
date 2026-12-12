#ifndef BENIGN_TRAFFIC_APP_H
#define BENIGN_TRAFFIC_APP_H

// ===================================================================
// Legitimate traffic (proposal 3.1 #2 / 4.4: parametric inter-arrival
// and packet-size models).
//
// Each BenignTrafficApp is one legit UDP flow: Poisson arrivals at a
// configured mean bit rate, packet sizes uniform in [64, 1500] bytes.
//
// SeedLegitTraffic() builds the episode's legit traffic mix:
//   * background flows   : random router pairs across the network
//   * service clients    : routers sending to the TARGET (the victim is
//                          a server).  The attack entry router is always
//                          one of them, so legit and attack traffic mix at
//                          the entry and share links toward the target.
//   * one legit elephant : a large legit flow.  It is a heavy hitter, so
//                          aggressive filtering can wrongly hit it (real
//                          false positives).
//   * flash crowd (opt.) : a sudden legit surge toward the target that
//                          congests one inbound link of the target.  No
//                          attack involved: filtering is the wrong answer,
//                          rerouting around the hot link is the right one.
// All rates scale with the link scale factor.
// ===================================================================

#include "ns3/application.h"
#include "ns3/socket.h"
#include "ns3/packet.h"
#include "ns3/uinteger.h"
#include "ns3/log.h"
#include "ns3/data-rate.h"
#include "ns3/random-variable-stream.h"
#include "ns3/inet-socket-address.h"
#include "ns3/udp-socket-factory.h"
#include "attack-tag.h"
#include "defense_state.h"
#include "nsfnet-topology.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <vector>

namespace ns3 {

class BenignTrafficApp : public Application
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("BenignTrafficApp")
            .SetParent<Application>()
            .AddConstructor<BenignTrafficApp>();
        return tid;
    }

    static constexpr double MAX_PKT_BYTES = 1472.0;   // MTU - IP - UDP
    static constexpr double MEAN_PKT_BYTES = (64.0 + MAX_PKT_BYTES) / 2.0;

    BenignTrafficApp()
        : m_rateBps(1e6),
          m_sizeRng(CreateObject<UniformRandomVariable>()),
          m_arrivalRng(CreateObject<ExponentialRandomVariable>())
    {
        m_sizeRng->SetAttribute("Min", DoubleValue(64));
        m_sizeRng->SetAttribute("Max", DoubleValue(MAX_PKT_BYTES));
    }

    void SetRemote(uint32_t nodeId, const Address& remoteAddress)
    {
        m_remoteNodeId = nodeId;
        m_remote = remoteAddress;
    }

    void SetRate(double bps) { m_rateBps = std::max(1e3, bps); }

private:
    void StartApplication() override
    {
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_socket->Connect(m_remote);
        m_arrivalRng->SetAttribute(
            "Mean", DoubleValue(MEAN_PKT_BYTES * 8.0 / m_rateBps));
        SendPacket();
    }

    void StopApplication() override
    {
        if (m_socket) m_socket->Close();
        Simulator::Cancel(m_sendEvent);
    }

    void SendPacket()
    {
        const uint32_t size = static_cast<uint32_t>(m_sizeRng->GetValue());
        Ptr<Packet> pkt = Create<Packet>(size);
        AttackTag tag;
        tag.SetAttack(false);
        pkt->AddByteTag(tag);

        if (m_socket->Send(pkt) >= 0)
        {
            g_window.legitSentPkts++;
            g_window.legitSentBytes += size;
            if (m_remoteNodeId == g_targetNode)
                g_window.legitToTargetSent += size;
        }

        m_sendEvent = Simulator::Schedule(
            Seconds(m_arrivalRng->GetValue()), &BenignTrafficApp::SendPacket, this);
    }

    Ptr<Socket> m_socket;
    Address m_remote;
    uint32_t m_remoteNodeId = 0;
    double m_rateBps;
    Ptr<UniformRandomVariable> m_sizeRng;
    Ptr<ExponentialRandomVariable> m_arrivalRng;
    EventId m_sendEvent;
};

// -------------------------------------------------------------------

struct LegitTrafficConfig
{
    uint32_t backgroundFlows = 8;
    double   backgroundMinMbps = 2.0, backgroundMaxMbps = 8.0;
    uint32_t serviceClients = 5;          // + the entry router
    double   serviceMinMbps = 2.0, serviceMaxMbps = 6.0;
    double   elephantMinMbps = 20.0, elephantMaxMbps = 40.0;
    bool     flashCrowd = false;
    double   flashStart = 6.0, flashDuration = 4.0;
    double   flashOverload = 1.5;         // x capacity of the hot link
    double   linkScale = 1.0;
    double   loadScale = 1.0;             // scales steady legit traffic (not flash)
    double   stopTime = 60.0;
};

struct LegitTrafficSummary
{
    std::string text;
    int flashHotNeighbor = -1;            // L in hot link L -> target
    double flashStart = -1.0, flashEnd = -1.0;
    std::vector<uint32_t> flashSources;
};

inline Ipv4Address PrimaryAddress(const Topology& topo, uint32_t node)
{
    return topo.nodes.Get(node)->GetObject<Ipv4>()->GetAddress(1, 0).GetLocal();
}

inline Ptr<BenignTrafficApp> InstallLegitFlow(const Topology& topo,
                                              uint32_t src, uint32_t dst,
                                              double bps, double start, double stop)
{
    Address remote(InetSocketAddress(PrimaryAddress(topo, dst), 9));
    Ptr<BenignTrafficApp> app = CreateObject<BenignTrafficApp>();
    app->SetRemote(dst, remote);
    app->SetRate(bps);
    topo.nodes.Get(src)->AddApplication(app);
    app->SetStartTime(Seconds(start));
    app->SetStopTime(Seconds(stop));
    return app;
}

inline double LinkRateBps(const Topology& topo, uint32_t a, uint32_t b)
{
    for (const auto& nb : topo.neighborMap.at(a))
    {
        if (nb.neighborId == b)
        {
            DataRateValue v;
            nb.localDevice->GetAttribute("DataRate", v);
            return static_cast<double>(v.Get().GetBitRate());
        }
    }
    return 0.0;
}

// rng is used for every random choice so scenarios are reproducible.
inline LegitTrafficSummary SeedLegitTraffic(const Topology& topo,
                                            uint32_t entry, uint32_t target,
                                            Ptr<UniformRandomVariable> rng,
                                            const LegitTrafficConfig& cfg)
{
    const uint32_t n = topo.nodes.GetN();
    const double mbps = 1e6 * cfg.linkScale * cfg.loadScale;
    LegitTrafficSummary s;
    std::ostringstream os;

    // Background pairs
    for (uint32_t i = 0; i < cfg.backgroundFlows; ++i)
    {
        uint32_t src = rng->GetInteger(0, n - 1);
        uint32_t dst = rng->GetInteger(0, n - 2);
        if (dst >= src) dst++;
        double r = rng->GetValue(cfg.backgroundMinMbps, cfg.backgroundMaxMbps);
        InstallLegitFlow(topo, src, dst, r * mbps, rng->GetValue(0.0, 0.5), cfg.stopTime);
    }

    // Service clients -> target (entry router always included)
    std::vector<uint32_t> clients{entry};
    for (uint32_t i = 0; i < cfg.serviceClients; ++i)
    {
        uint32_t c = rng->GetInteger(0, n - 1);
        if (c != target && std::find(clients.begin(), clients.end(), c) == clients.end())
            clients.push_back(c);
    }
    os << "clients=";
    for (uint32_t c : clients)
    {
        if (c == target)
            continue;
        double r = rng->GetValue(cfg.serviceMinMbps, cfg.serviceMaxMbps);
        InstallLegitFlow(topo, c, target, r * mbps, rng->GetValue(0.0, 0.5), cfg.stopTime);
        os << c << ",";
    }

    // Legit elephant (heavy hitter).  Half of the time it leaves from the
    // attack entry router, so filtering there also hits a legit flow.
    {
        const bool atEntry = rng->GetValue(0.0, 1.0) < 0.5;
        uint32_t src = rng->GetInteger(0, n - 1);
        if (atEntry) src = entry;
        uint32_t dst = rng->GetInteger(0, n - 2);
        if (dst >= src) dst++;
        double r = rng->GetValue(cfg.elephantMinMbps, cfg.elephantMaxMbps);
        InstallLegitFlow(topo, src, dst, r * mbps, rng->GetValue(0.0, 0.5), cfg.stopTime);
        os << " elephant=" << src << "->" << dst << "@" << int(r) << "Mbps";
    }

    // Flash crowd toward the target over its weakest inbound link
    if (cfg.flashCrowd)
    {
        uint32_t hot = 0;
        double hotRate = 1e30;
        for (const auto& nb : topo.neighborMap.at(target))
        {
            double r = LinkRateBps(topo, nb.neighborId, target);
            if (r < hotRate)
            {
                hotRate = r;
                hot = nb.neighborId;
            }
        }

        // Sources whose shortest path reaches the target via `hot`.
        for (uint32_t r = 0; r < n; ++r)
        {
            if (r == target)
                continue;
            auto path = FindShortestPath(topo.neighborMap, r, target);
            if (path.size() >= 2 && path[path.size() - 2] == hot)
                s.flashSources.push_back(r);
        }
        while (s.flashSources.size() > 4)
            s.flashSources.erase(s.flashSources.begin() +
                                 rng->GetInteger(0, s.flashSources.size() - 1));

        const double total = cfg.flashOverload * hotRate;
        const double per = total / std::max<size_t>(1, s.flashSources.size());
        // several medium flows per source: individually NOT heavy hitters
        const int flowsPerSource = 6;
        for (uint32_t src : s.flashSources)
            for (int k = 0; k < flowsPerSource; ++k)
                InstallLegitFlow(topo, src, target, per / flowsPerSource,
                                 cfg.flashStart, cfg.flashStart + cfg.flashDuration);

        s.flashHotNeighbor = static_cast<int>(hot);
        s.flashStart = cfg.flashStart;
        s.flashEnd = cfg.flashStart + cfg.flashDuration;
        os << " flash=" << hot << "->" << target << " ("
           << hotRate / 1e6 << "Mbps x" << cfg.flashOverload << ") src=";
        for (uint32_t f : s.flashSources) os << f << ",";
        os << " t=" << s.flashStart << "-" << s.flashEnd << "s";
    }

    s.text = os.str();
    return s;
}

} // namespace ns3
#endif
