#ifndef PACKET_CLASS_H
#define PACKET_CLASS_H
// Three-way packet classification for the REWARD counters.
//
//   BENIGN : carries an AttackTag with isAttack == false   (BenignTrafficApp)
//   ATTACK : carries an AttackTag with isAttack == true    (flood apps)
//   OTHER  : no tag at all.  These are packets the stack generates by itself,
//            e.g. the ICMP "port unreachable" replies the victim sends for every
//            UDP flood packet, or TCP RSTs for every SYN.  They are consequences
//            of the attack, not legitimate traffic, so they must not be counted
//            as either benign or attack.
//
// The apps attach the tag with AddByteTag(), so it must be read back with
// FindFirstMatchingByteTag() (NOT PeekPacketTag()).

#include "ns3/packet.h"
#include "attack-tag.h"

namespace ns3 {

enum class PktClass { BENIGN, ATTACK, OTHER };

inline PktClass ClassifyPacket(Ptr<const Packet> pkt)
{
    AttackTag tag;
    if (!pkt->FindFirstMatchingByteTag(tag))
        return PktClass::OTHER;
    return tag.IsAttack() ? PktClass::ATTACK : PktClass::BENIGN;
}

} // namespace ns3
#endif