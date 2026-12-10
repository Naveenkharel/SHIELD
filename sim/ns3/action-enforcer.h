#ifndef ACTION_ENFORCER_H
#define ACTION_ENFORCER_H

#include "ns3/traffic-control-module.h"
#include "enforcement_state.h"
#include "reward_utils.h"
#include "packet_class.h"
#include "reward_computation.h"

namespace ns3 {

class ActionEnforcingQueueDisc : public QueueDisc
{
public:
    static TypeId GetTypeId();
    ActionEnforcingQueueDisc();

    // Real occupancy (base-class GetNPackets() stays 0 because m_queue bypasses it).
    uint32_t GetQueueLength() const { return static_cast<uint32_t>(m_queue.size()); }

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
        .AddAttribute("NodeId",
                      "Node ID 0-13.",
                      UintegerValue(0),
                      MakeUintegerAccessor(&ActionEnforcingQueueDisc::m_nodeId),
                      MakeUintegerChecker<uint32_t>());
    return tid;
}

NS_OBJECT_ENSURE_REGISTERED(ActionEnforcingQueueDisc);

inline ActionEnforcingQueueDisc::ActionEnforcingQueueDisc()
    : m_nodeId(0),
      m_rng(CreateObject<UniformRandomVariable>())
{
    SetMaxSize(QueueSize("1000p"));
    m_rng->SetAttribute("Min", DoubleValue(0.0));
    m_rng->SetAttribute("Max", DoubleValue(1.0));
}

inline bool ActionEnforcingQueueDisc::DoEnqueue(Ptr<QueueDiscItem> item)
{
    const PktClass cls = ClassifyPacket(item->GetPacket());   // OTHER (untagged) is ignored by the reward
    if (m_nodeId < g_rewardState.size())
    {
        if (cls == PktClass::ATTACK)      g_rewardState[m_nodeId].arrivedAttack++;
        else if (cls == PktClass::BENIGN) g_rewardState[m_nodeId].arrivedLegit++;
    }

    int action = g_enforcementState[m_nodeId];

    double keepProbability = 1.0;
    switch (action)
    {
    case 0: keepProbability = 1.0;  break;
    case 1: keepProbability = 0.5;  break;
    case 2: keepProbability = 0.1;  break;
    case 3: keepProbability = 0.0;  break;
    case 4: keepProbability = 0.7;  break;
    default: keepProbability = 1.0; break;
    }

    // Enforcement drop: explicitly call DropBeforeEnqueue so the Drop
    // trace fires regardless of ns-3 version behavior on `return false`.
    if (m_rng->GetValue() >= keepProbability)
    {
        DropBeforeEnqueue(item, "EnforcementDrop");
        return false;
    }

    // Queue-full drop
    if (GetMaxSize().GetValue() <= m_queue.size())
    {
        DropBeforeEnqueue(item, "QueueFull");
        return false;
    }

    m_queue.push_back(item);

    if (m_nodeId < g_rewardState.size())
    {
        if (cls == PktClass::ATTACK)      g_rewardState[m_nodeId].attackForwarded++;
        else if (cls == PktClass::BENIGN) g_rewardState[m_nodeId].legitForwarded++;
    }

    return true;
}

inline Ptr<QueueDiscItem> ActionEnforcingQueueDisc::DoDequeue()
{
    if (!m_queue.empty())
    {
        Ptr<QueueDiscItem> it = m_queue.front();
        m_queue.pop_front();
        return it;
    }
    return nullptr;
}

inline Ptr<const QueueDiscItem> ActionEnforcingQueueDisc::DoPeek()
{
    return m_queue.empty() ? nullptr : m_queue.front();
}

inline bool ActionEnforcingQueueDisc::CheckConfig() { return true; }
inline void ActionEnforcingQueueDisc::InitializeParams() {}

} // namespace ns3
#endif