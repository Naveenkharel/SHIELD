#ifndef REWARD_UTILS_H
#define REWARD_UTILS_H

#include "ns3/packet.h"
#include "attack-tag.h"

namespace ns3 {

inline bool IsAttackPacket(Ptr<const Packet> pkt)
{
    ByteTagIterator it = pkt->GetByteTagIterator();
    while (it.HasNext())
    {
        ByteTagIterator::Item item = it.Next();
        if (item.GetTypeId() == AttackTag::GetTypeId())
        {
            AttackTag tag;
            item.GetTag(tag);
            return tag.IsAttack();
        }
    }
    return false;
}

} // namespace ns3
#endif