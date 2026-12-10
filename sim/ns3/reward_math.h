#ifndef REWARD_MATH_H
#define REWARD_MATH_H
// Pure reward arithmetic. NO ns-3 dependencies, so it can be unit-tested
// with plain g++ (see test_reward_math.cpp).

#include <vector>
#include <cstdint>
#include <algorithm>

namespace ns3 {

enum class Action { NONE, RATE_LIMIT, THROTTLE, DROP, REROUTE };

struct RouterRewardState
{
    uint32_t arrivedLegit    = 0;   // counted in DoEnqueue, BEFORE enforcement
    uint32_t arrivedAttack   = 0;
    uint32_t legitDropped    = 0;   // from qdisc Drop trace
    uint32_t attackDropped   = 0;
    uint32_t legitForwarded  = 0;   // counted in DoEnqueue, AFTER enforcement
    uint32_t attackForwarded = 0;
};

// ---------------------------------------------------------------------
// Weights.  Per-step reward range is roughly [-3, +1].
//   W_LEGIT  : legit traffic delivered (global, volume-weighted)
//   W_ATTACK : fraction of the attack that still gets through the path
//   W_WASTE  : cost of acting where it does not help (fixed denominator N,
//              so every wasted action costs the same W_WASTE/N)
// ---------------------------------------------------------------------
constexpr double W_LEGIT  = 1.0;
constexpr double W_ATTACK = 2.0;
constexpr double W_WASTE  = 1.0;

struct RewardBreakdown
{
    double legitFrac = 1.0;  // delivered legit / offered legit (all routers)
    double reach     = 0.0;  // attack surviving the whole path, in [0,1]
    double waste     = 0.0;  // sum over acting routers of legit-share, / N
    double reward    = 0.0;
};

inline RewardBreakdown ComputeRewardFromCounters(
    const std::vector<RouterRewardState>& st,
    const std::vector<Action>& actions)
{
    RewardBreakdown b;
    const size_t n = std::min(st.size(), actions.size());
    if (n == 0) return b;

    double legitArr = 0.0, legitKept = 0.0;
    double maxAtkArr = 0.0, minAtkFwd = -1.0;
    double waste = 0.0;

    for (size_t i = 0; i < n; ++i)
    {
        const RouterRewardState& s = st[i];

        legitArr  += s.arrivedLegit;
        legitKept += std::min(s.legitForwarded, s.arrivedLegit);

        // The attack flow is a single path.  Routers on it that still see
        // attack packets have arrivedAttack > 0.  What reaches the victim is
        // what the *least permissive* router on that path let through, and
        // the offered volume is the largest arrival count (the entry router).
        if (s.arrivedAttack > 0)
        {
            maxAtkArr = std::max(maxAtkArr, static_cast<double>(s.arrivedAttack));
            const double f = std::min(s.attackForwarded, s.arrivedAttack);
            minAtkFwd = (minAtkFwd < 0.0) ? f : std::min(minAtkFwd, f);
        }

        if (actions[i] != Action::NONE)
        {
            const double tot = static_cast<double>(s.arrivedLegit) + s.arrivedAttack;
            waste += (tot > 0.0) ? (s.arrivedLegit / tot) : 1.0;
        }
    }

    b.legitFrac = (legitArr > 0.0) ? legitKept / legitArr : 1.0;
    b.reach     = (maxAtkArr > 0.0) ? std::min(1.0, std::max(0.0, minAtkFwd / maxAtkArr)) : 0.0;
    b.waste     = waste / static_cast<double>(n);
    b.reward    = W_LEGIT * b.legitFrac - W_ATTACK * b.reach - W_WASTE * b.waste;
    return b;
}

} // namespace ns3
#endif