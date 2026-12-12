#ifndef ACTION_ENFORCER_H
#define ACTION_ENFORCER_H

// ===================================================================
// ActionEnforcingQueueDisc — root qdisc on every router egress device.
//
// Label-free enforcement (proposal 4.9.2):
//   0 Allow      : forward everything
//   1 Rate-limit : SUSPICIOUS flows forwarded with probability 0.5
//   2 Throttle   : SUSPICIOUS flows forwarded with probability 0.1
//   3 Drop       : SUSPICIOUS flows discarded
//   4 Reroute    : nothing dropped; RerouteManager changes the next hop
//                  of traffic toward the target
// "Suspicious" = per-router heavy-hitter flow (see defense_state.h),
// computed from packet headers only.  Non-suspicious flows are never
// touched by 1-3, so legitimate traffic is only hit when it is itself a
// heavy hitter (a real false positive).
//
// Fast tier: if this router's MARL action is Allow and the fast tier is
// ENGAGED, Rate-limit (1) is applied.
//
// The AttackTag label is read ONLY to update ground-truth counters.
// ===================================================================

#include "ns3/traffic-control-module.h"
#include "ns3/random-variable-stream.h"
#include "ns3/ipv4-queue-disc-item.h"

#include "enforcement_state.h"
#include "packet_class.h"
#include "defense_state.h"

#include <deque>
#include <cstdint>

namespace ns3 {

class ActionEnforcingQueueDisc : public QueueDisc
{
public:
    static TypeId GetTypeId();
    ActionEnforcingQueueDisc();

    uint32_t GetQueueLength() const
    {
        return static_cast<uint32_t>(m_queue.size());
    }

private:
    bool DoEnqueue(Ptr<QueueDiscItem> item) override;
    Ptr<QueueDiscItem> DoDequeue() override;
    Ptr<const QueueDiscItem> DoPeek() override;
    bool CheckConfig() override;
    void InitializeParams() override;

    uint32_t m_nodeId;
    Ptr<UniformRandomVariable> m_rng;
    std::deque<Ptr<QueueDiscItem>> m_queue;
};

inline TypeId ActionEnforcingQueueDisc::GetTypeId()
{
    static TypeId tid = TypeId("ns3::ActionEnforcingQueueDisc")
        .SetParent<QueueDisc>()
        .SetGroupName("TrafficControl")
        .AddConstructor<ActionEnforcingQueueDisc>()
        .AddAttribute(
            "NodeId",
            "Node ID 0-13.",
            UintegerValue(0),
            MakeUintegerAccessor(&ActionEnforcingQueueDisc::m_nodeId),
            MakeUintegerChecker<uint32_t>()
        );

    return tid;
}

NS_OBJECT_ENSURE_REGISTERED(ActionEnforcingQueueDisc);

inline ActionEnforcingQueueDisc::ActionEnforcingQueueDisc()
    : m_nodeId(0),
      m_rng(CreateObject<UniformRandomVariable>())
{
    SetMaxSize(QueueSize("1000p"));
}

// Effective action of a router right now (MARL action, or fast-tier
// rate-limit while the MARL action is Allow).
inline int EffectiveAction(uint32_t node, bool* fromFastTier = nullptr)
{
    int a = node < g_enforcementState.size() ? g_enforcementState[node] : 0;

    if (fromFastTier)
        *fromFastTier = false;

    if (a == 0 && node < N_ROUTERS &&
        g_defense[node].state == FastState::ENGAGED)
    {
        if (fromFastTier)
            *fromFastTier = true;
        return 1;
    }
    return a;
}

inline bool ActionEnforcingQueueDisc::DoEnqueue(Ptr<QueueDiscItem> item)
{
    Ptr<Packet> pkt = item->GetPacket();
    const PktClass cls = ClassifyPacket(pkt);   // counters only

    Ptr<Ipv4QueueDiscItem> ipItem = DynamicCast<Ipv4QueueDiscItem>(item);

    bool fromFast = false;
    const int action = EffectiveAction(m_nodeId, &fromFast);

    double keep = 1.0;
    bool mitigated = false;

    if (ipItem)
    {
        const Ipv4Header& h = ipItem->GetHeader();
        const uint64_t flow = MakeFlowKey(h.GetSource(), h.GetDestination());
        DefenseOnEgress(m_nodeId, flow);

        if (action >= 1 && action <= 3)
        {
            if (IsSuspicious(m_nodeId, flow))
            {
                keep = (action == 1) ? 0.5 : (action == 2) ? 0.1 : 0.0;
                mitigated = true;
            }
        }
        // Action 4 (Reroute) is applied by RerouteManager in the routing
        // tables; it filters nothing here, so it never counts toward
        // detection rate or false-positive rate.
    }

    if (mitigated)
    {
        MitigatedTag mt;
        if (!pkt->PeekPacketTag(mt))
        {
            pkt->AddPacketTag(mt);
            if (cls == PktClass::ATTACK)
            {
                g_window.attackMitigated++;
                if (!fromFast)
                    g_marlMitigatedAttackThisWindow++;
            }
            else if (cls == PktClass::BENIGN)
            {
                g_window.legitMitigated++;
            }
        }
    }

    if (keep < 1.0 && m_rng->GetValue() >= keep)
    {
        if (cls == PktClass::ATTACK) g_window.attackEnfDrops++;
        else if (cls == PktClass::BENIGN) g_window.legitEnfDrops++;
        DropBeforeEnqueue(item, "EnforcementDrop");
        return false;
    }

    if (GetMaxSize().GetValue() <= m_queue.size())
    {
        if (cls == PktClass::ATTACK) g_window.attackQueueDrops++;
        else if (cls == PktClass::BENIGN) g_window.legitQueueDrops++;
        DropBeforeEnqueue(item, "QueueFull");
        return false;
    }

    m_queue.push_back(item);
    return true;
}

inline Ptr<QueueDiscItem> ActionEnforcingQueueDisc::DoDequeue()
{
    if (!m_queue.empty())
    {
        Ptr<QueueDiscItem> item = m_queue.front();
        m_queue.pop_front();
        return item;
    }

    return nullptr;
}

inline Ptr<const QueueDiscItem> ActionEnforcingQueueDisc::DoPeek()
{
    return m_queue.empty() ? nullptr : m_queue.front();
}

inline bool ActionEnforcingQueueDisc::CheckConfig()
{
    return true;
}

inline void ActionEnforcingQueueDisc::InitializeParams()
{
}

} // namespace ns3

#endif
