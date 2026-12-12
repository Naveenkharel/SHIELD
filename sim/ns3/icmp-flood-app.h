#ifndef ICMP_FLOOD_APP_H
#define ICMP_FLOOD_APP_H

#include "ns3/application.h"
#include "ns3/socket.h"
#include "ns3/packet.h"
#include "ns3/icmpv4.h"
#include "ns3/uinteger.h"
#include "attack-tag.h"
#include "defense_state.h"
#include "flood_shape.h"

namespace ns3 {

class IcmpFloodApp : public Application
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("IcmpFloodApp")
            .SetParent<Application>()
            .AddConstructor<IcmpFloodApp>();
        return tid;
    }

    // Ping flood with large echo requests (ping -s 1000): 1000 B payload
    // + 4 B echo id/seq + 4 B ICMP header + 20 B IPv4 = 1028 B on the wire.
    // A volumetric flood: rate = intensity x link capacity / 1028 B.
    IcmpFloodApp() : m_intensity(0.5), m_packetSize(1028) {}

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
        double pps = desiredBps / (m_packetSize * 8.0);
        m_interval = Seconds(1.0 / pps);
    }

private:
    void StartApplication() override
    {
        m_shape.startSec = Simulator::Now().GetSeconds();
        m_socket = Socket::CreateSocket(GetNode(), TypeId::LookupByName("ns3::Ipv4RawSocketFactory"));
        m_socket->SetAttribute("Protocol", UintegerValue(1)); // ICMP
        m_socket->Connect(m_remote);
        SendEcho();
    }

    void StopApplication() override
    {
        if (m_socket) m_socket->Close();
        Simulator::Cancel(m_sendEvent);
    }

    void SendEcho()
    {
        Ptr<Packet> pkt = Create<Packet>(1000); // echo payload
        Icmpv4Echo echo;
        echo.SetSequenceNumber(0);
        echo.SetIdentifier(0);
        pkt->AddHeader(echo);

        Icmpv4Header icmpHeader;
        icmpHeader.SetType(Icmpv4Header::ICMPV4_ECHO);
        icmpHeader.SetCode(0);
        icmpHeader.EnableChecksum();   // valid ICMP checksum in captures
        pkt->AddHeader(icmpHeader);

        AttackTag tag;
        tag.SetAttack(true, AttackType::ICMP_FLOOD);
        pkt->AddByteTag(tag);

        if (m_socket->Send(pkt) >= 0)
            g_window.attackSentPkts++;
        m_sendEvent = Simulator::Schedule(
            FloodNextGap(m_rv, m_interval.GetSeconds(), m_shape), &IcmpFloodApp::SendEcho, this);
    }

    Ptr<Socket> m_socket;
    Address m_remote;
    uint32_t m_remoteNodeId;
    DataRate m_linkRate;
    double m_intensity;
    uint32_t m_packetSize;
    Time m_interval;
    EventId m_sendEvent;
    FloodShape m_shape;
    Ptr<ExponentialRandomVariable> m_rv = CreateObject<ExponentialRandomVariable>();
};

} // namespace ns3
#endif