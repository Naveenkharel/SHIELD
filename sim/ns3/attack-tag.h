#ifndef ATTACK_TAG_H
#define ATTACK_TAG_H

#include "ns3/tag.h"
#include "ns3/log.h"
#include "ns3/nstime.h"
#include "ns3/simulator.h"

namespace ns3 {

enum class AttackType : uint8_t {
    NONE = 0,
    UDP_FLOOD = 1,
    TCP_SYN_FLOOD = 2,
    ICMP_FLOOD = 3
};

// Ground-truth label + send time.  Used ONLY for reward / evaluation
// counters; agents never see it (label-free property, proposal 3.1 #3).
class AttackTag : public Tag
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("AttackTag")
            .SetParent<Tag>()
            .AddConstructor<AttackTag>();
        return tid;
    }

    TypeId GetInstanceTypeId() const override { return GetTypeId(); }
    uint32_t GetSerializedSize() const override { return 2 + 8; }

    void Serialize(TagBuffer buf) const override {
        buf.WriteU8(static_cast<uint8_t>(m_isAttack));
        buf.WriteU8(m_type);
        buf.WriteU64(static_cast<uint64_t>(m_sendTimeNs));
    }

    void Deserialize(TagBuffer buf) override {
        m_isAttack = buf.ReadU8();
        m_type = buf.ReadU8();
        m_sendTimeNs = static_cast<int64_t>(buf.ReadU64());
    }

    void Print(std::ostream &os) const override {
        os << "attack=" << m_isAttack << " type=" << int(m_type);
    }

    void SetAttack(bool isAttack, AttackType type = AttackType::NONE) {
        m_isAttack = isAttack;
        m_type = static_cast<uint8_t>(type);
        m_sendTimeNs = Simulator::Now().GetNanoSeconds();
    }

    bool IsAttack() const { return m_isAttack; }
    AttackType GetAttackType() const { return static_cast<AttackType>(m_type); }
    Time GetSendTime() const { return NanoSeconds(m_sendTimeNs); }

private:
    bool m_isAttack = false;
    uint8_t m_type = 0;
    int64_t m_sendTimeNs = 0;
};

// Marks a packet that has already been counted as "touched by a
// mitigation" so detection / false-positive rates count it once.
class MitigatedTag : public Tag
{
public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("MitigatedTag")
            .SetParent<Tag>()
            .AddConstructor<MitigatedTag>();
        return tid;
    }

    TypeId GetInstanceTypeId() const override { return GetTypeId(); }
    uint32_t GetSerializedSize() const override { return 1; }
    void Serialize(TagBuffer buf) const override { buf.WriteU8(1); }
    void Deserialize(TagBuffer buf) override { buf.ReadU8(); }
    void Print(std::ostream &os) const override { os << "mitigated"; }
};

} // namespace ns3
#endif
