#ifndef TCP_SYN_FLOOD_APP_H
#define TCP_SYN_FLOOD_APP_H

#include "ns3/application.h"
#include "ns3/socket.h"
#include "ns3/packet.h"
#include "ns3/tcp-header.h"
#include "attack-tag.h"
#include "defense_state.h"
#include "flood_shape.h"
#include "ns3/uinteger.h"
#include "ns3/ipv4.h"
#include "ns3/inet-socket-address.h"
namespace ns3 {

class TcpSynFloodApp : public Application
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("TcpSynFloodApp")
            .SetParent<Application>()
            .AddConstructor<TcpSynFloodApp>();
        return tid;
    }

    TcpSynFloodApp() : m_intensity(0.5) {} // SYN = 20 IP + 20 TCP bytes, no options

    void SetRemote(uint32_t nodeId, const Address &remoteAddress)
    {
        m_remoteNodeId = nodeId;
        m_remote = remoteAddress;
    }

    // Timing pattern (constant / pulsing / ramp), see flood_shape.h
    void SetShape(const FloodShape& shape) { m_shape = shape; }

    void SetIntensity(double fraction, DataRate linkRate)
    {
        m_intensity = fraction;
        m_linkRate = linkRate;
        uint64_t desiredBps = static_cast<uint64_t>(m_linkRate.GetBitRate() * m_intensity);
        // SYN floods exhaust server state, not bandwidth.  Intensity is the
        // packet rate relative to the link's packet capacity at MTU size
        // (same pps as a UDP/ICMP flood of equal intensity); sizing it by
        // 40-byte packets would mean millions of pps and a 37x slower sim.
        // A SYN flood is a connection-request (state-exhaustion) attack,
        // not a bandwidth attack: each SYN is only 40 B (20 IPv4 + 20 TCP,
        // as sent by hping3 -S).  Its intensity is measured against the
        // target's request-handling capacity, which we equate with the
        // packets/s its last-hop link can deliver at MTU size.  At 100 %
        // the server receives as many requests as it can process; the
        // links themselves stay almost idle (~3 % utilisation).
        double pps = desiredBps / (1500 * 8.0);
        m_interval = Seconds(1.0 / pps);
    }

private:
    void StartApplication() override     {
        m_shape.startSec = Simulator::Now().GetSeconds();
   
    m_socket = Socket::CreateSocket(GetNode(),
                   TypeId::LookupByName("ns3::Ipv4RawSocketFactory"));
    m_socket->SetAttribute("Protocol", UintegerValue(6));   // 6 = TCP
    m_socket->Connect(m_remote);
    SendSyn();
     }

    void StopApplication() override
    {
        if (m_socket) m_socket->Close();
        Simulator::Cancel(m_sendEvent);
    }

    void SendSyn()
    {
        Ptr<Packet> pkt = Create<Packet>(0);
        TcpHeader tcpHeader;
        tcpHeader.SetFlags(TcpHeader::SYN);   // pure SYN, no handshake
        tcpHeader.SetSourcePort(1024);
        tcpHeader.SetDestinationPort(80);
        tcpHeader.SetWindowSize(65535);
        // Valid TCP checksum over the IPv4 pseudo-header, as a real stack
        // would send (only visible in packet captures; the simulation does
        // not verify checksums).
        tcpHeader.EnableChecksums();
        tcpHeader.InitializeChecksum(
            GetNode()->GetObject<Ipv4>()->GetAddress(1, 0).GetLocal(),
            InetSocketAddress::ConvertFrom(m_remote).GetIpv4(), 6);
        pkt->AddHeader(tcpHeader);

        AttackTag tag;
        tag.SetAttack(true, AttackType::TCP_SYN_FLOOD);
        pkt->AddByteTag(tag);

        if (m_socket->Send(pkt) >= 0)
            g_window.attackSentPkts++;
        m_sendEvent = Simulator::Schedule(
            FloodNextGap(m_rv, m_interval.GetSeconds(), m_shape), &TcpSynFloodApp::SendSyn, this);
    }

    Ptr<Socket> m_socket;
    Address m_remote;
    uint32_t m_remoteNodeId;
    DataRate m_linkRate;
    double m_intensity;
    Time m_interval;
    EventId m_sendEvent;
    FloodShape m_shape;
    Ptr<ExponentialRandomVariable> m_rv = CreateObject<ExponentialRandomVariable>();
};

} // namespace ns3
#endif