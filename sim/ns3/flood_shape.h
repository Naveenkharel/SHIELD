#ifndef FLOOD_SHAPE_H
#define FLOOD_SHAPE_H
// Timing of attack packets, shared by the UDP, TCP SYN and ICMP floods.
//
// Packets leave with exponentially distributed gaps (Poisson arrivals, the
// aggregate of many independent bots) around the flood's mean rate.  The
// rate over time follows one of three patterns:
//   0 CONSTANT  full rate for the whole attack (used in training)
//   1 PULSING   on/off square wave: full rate for onSec, silent for offSec
//               (a "pulsing" / shrew-style flood that tries to slip between
//               detection windows)
//   2 RAMP      rate rises linearly from 5 % to 100 % over the attack
//               (a slowly escalating flood that tries to drag the
//               detector's sense of "normal" along with it)
// Patterns 1 and 2 are never seen in training: they are adaptive-attacker
// tests.

#include "ns3/nstime.h"
#include "ns3/random-variable-stream.h"
#include "ns3/simulator.h"

#include <algorithm>
#include <cmath>

namespace ns3 {

enum FloodPattern { FLOOD_CONSTANT = 0, FLOOD_PULSING = 1, FLOOD_RAMP = 2 };

struct FloodShape
{
    int pattern = FLOOD_CONSTANT;
    double onSec = 0.4, offSec = 0.6;   // pulsing
    double startSec = 0.0;              // set when the flood starts
    double durationSec = 1.0;           // ramp length = attack duration
};

// Delay until the next attack packet.  baseIntervalSec = 1 / full rate.
inline Time FloodNextGap(Ptr<ExponentialRandomVariable> rv, double baseIntervalSec,
                         const FloodShape& s)
{
    const double now = Simulator::Now().GetSeconds();
    const double el = std::max(0.0, now - s.startSec);
    double mean = baseIntervalSec;
    if (s.pattern == FLOOD_RAMP)
    {
        const double f = 0.05 + 0.95 * std::min(1.0, el / std::max(1e-3, s.durationSec));
        mean = baseIntervalSec / f;
    }
    double gap = rv->GetValue(mean, 0.0);
    if (s.pattern == FLOOD_PULSING)
    {
        const double period = s.onSec + s.offSec;
        const double ph = std::fmod(el + gap, period);
        if (ph >= s.onSec)                        // would land in the off phase:
            gap += period - ph;                   // wait for the next burst
    }
    return Seconds(std::max(gap, 1e-7));
}

} // namespace ns3
#endif
