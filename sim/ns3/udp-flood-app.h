#ifndef UDP_FLOOD_APP_H
#define UDP_FLOOD_APP_H

#include "ns3/application.h"
#include "ns3/socket.h"
#include "ns3/packet.h"
#include "ns3/log.h"
#include "attack-tag.h"
#include "defense_state.h"
#include "flood_shape.h"

namespace ns3 {

class UdpFloodApp : public Application
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("UdpFloodApp")
            .SetParent<Application>()
            .AddConstructor<UdpFloodApp>();
        return tid;
    }

    UdpFloodApp() : m_intensity(0.5), m_packetSize(1472) {}  // 1500 MTU - 20 IP - 8 UDP: no fragmentation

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
        // Convert intensity to sending rate:
        // desired bitrate = fraction * linkRate (bps)
        // packet rate (pps) = desired bitrate / (packet_size * 8)
        uint64_t desiredBps = static_cast<uint64_t>(m_linkRate.GetBitRate() * m_intensity);
        double pps = desiredBps / (m_packetSize * 8.0);
        m_interval = Seconds(1.0 / pps);
    }

private:
    void StartApplication() override
    {
        m_shape.startSec = Simulator::Now().GetSeconds();
        m_socket = Socket::CreateSocket(GetNode(), UdpSocketFactory::GetTypeId());
        m_socket->Connect(m_remote);
        SendPacket();
    }

    void StopApplication() override
    {
        if (m_socket) m_socket->Close();
        Simulator::Cancel(m_sendEvent);
    }

    void SendPacket()
    {
        Ptr<Packet> pkt = Create<Packet>(m_packetSize);
        AttackTag tag;
        tag.SetAttack(true, AttackType::UDP_FLOOD);
        pkt->AddByteTag(tag);
        if (m_socket->Send(pkt) >= 0)
            g_window.attackSentPkts++;
        m_sendEvent = Simulator::Schedule(
            FloodNextGap(m_rv, m_interval.GetSeconds(), m_shape), &UdpFloodApp::SendPacket, this);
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