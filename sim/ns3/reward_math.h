#ifndef REWARD_MATH_H
#define REWARD_MATH_H
// ===================================================================
// Team reward (proposal 4.9.3).  Pure arithmetic, NO ns-3 dependency, so
// it can be unit-tested with plain g++ (see test_reward_math.cpp).
//
//   r =  W_LEGIT  * legitFrac          legit bytes delivered / sent
//      - W_VICTIM * max(0, victimLoad - VICTIM_HEADROOM)
//                                      victimLoad = attack pkts at the
//                                      victim / its link capacity.  A
//                                      server absorbs a little attack load
//                                      (headroom) without harm.
//      - W_QUEUE  * meanQueue          queues returning to baseline
//      - W_COLLATERAL * collateral     legit packets the DEFENCE itself
//                                      dropped / legit packets sent
//                                      (ground-truth false positives; the
//                                      proposal's FP penalty, label used
//                                      only in the reward)
//      - sum_i cost(a_i, stressed_i)   per-router action cost
//      - W_FLAP * routeChanges         routers that switched reroute on/off
//                                      this step (route-flap damping;
//                                      without it agents toggled Reroute
//                                      every step as crude load balancing)
//
// cost(a, stressed): proportional-response cost.  Heavier actions cost
// more.  An action at a router that is NOT stressed (arrival and queue
// within 1 sigma of its own baseline) is a false positive and costs
// FP_MULT times more (proposal: "penalty for aggressive action when
// queue growth is within 1 sigma of normal").
//
// Why the old reward collapsed to Drop: it charged attack "reach" at
// 2x weight and only a legit *share* as the price of acting, and every
// action hit ALL traffic.  Drop always maximised it.  Now:
//   * filtering only hits suspicious flows, so legit collateral is real
//     only for legit heavy hitters (elephants), and
//   * the victim term only counts load above the headroom, while the
//     action cost grows with severity, so the cheapest action that brings
//     the attack down ENOUGH wins (single entry router, no collateral):
//        intensity < ~0.16          -> Rate-limit (50% left is tolerable)
//        ~0.16 .. ~0.7              -> Throttle
//        > ~0.7                     -> Drop
//     Collateral on legit heavy hitters shifts this toward lighter
//     actions.
//        congestion without an attack (flash crowd) -> Reroute
//        nothing wrong  -> Allow
// ===================================================================

#include <algorithm>
#include <cstdint>
#include <vector>

namespace ns3 {

enum class Action { NONE, RATE_LIMIT, THROTTLE, DROP, REROUTE };

constexpr double W_LEGIT  = 1.0;
constexpr double W_VICTIM = 2.0;
constexpr double VICTIM_HEADROOM = 0.05;
constexpr double W_QUEUE  = 0.5;
// Shedding an overloaded legit flow barely changes delivered bytes (the
// excess would be lost in the queue anyway), so without this term
// rate-limiting a flash crowd looked as good as rerouting it.
constexpr double W_COLLATERAL = 1.0;
constexpr double W_FLAP = 0.1;

constexpr double COST_RATE_LIMIT = 0.01;
constexpr double COST_THROTTLE   = 0.07;
constexpr double COST_DROP       = 0.11;
constexpr double COST_REROUTE    = 0.03;
constexpr double FP_MULT         = 4.0;

inline double ActionCost(Action a)
{
    switch (a)
    {
    case Action::RATE_LIMIT: return COST_RATE_LIMIT;
    case Action::THROTTLE:   return COST_THROTTLE;
    case Action::DROP:       return COST_DROP;
    case Action::REROUTE:    return COST_REROUTE;
    default:                 return 0.0;
    }
}

struct RewardInputs
{
    double legitSentBytes = 0.0;
    double legitDelivBytes = 0.0;
    double attackDelivPkts = 0.0;
    double victimCapacityPkts = 1.0;   // victim link capacity per window
    double meanQueue = 0.0;            // mean router queue fraction [0,1]
    double legitSentPkts = 0.0;
    double legitEnfDropPkts = 0.0;     // legit packets dropped by actions 1-3
    double routeChanges = 0.0;         // routers whose reroute state toggled
    std::vector<Action> actions;
    std::vector<bool> stressed;
};

struct RewardBreakdown
{
    double legitFrac = 1.0;
    double victimLoad = 0.0;
    double queue = 0.0;
    double collateral = 0.0;
    double actionCost = 0.0;
    uint32_t falsePositives = 0;
    double reward = 0.0;
};

inline RewardBreakdown ComputeRewardFromInputs(const RewardInputs& in)
{
    RewardBreakdown b;

    b.legitFrac = in.legitSentBytes > 0.0
        ? std::min(1.0, std::max(0.0, in.legitDelivBytes / in.legitSentBytes))
        : 1.0;

    b.victimLoad = in.victimCapacityPkts > 0.0
        ? std::min(1.5, in.attackDelivPkts / in.victimCapacityPkts)
        : 0.0;

    b.queue = std::min(1.0, std::max(0.0, in.meanQueue));

    b.collateral = in.legitSentPkts > 0.0
        ? std::min(1.0, in.legitEnfDropPkts / in.legitSentPkts)
        : 0.0;

    for (size_t i = 0; i < in.actions.size(); ++i)
    {
        const double c = ActionCost(in.actions[i]);
        if (c <= 0.0)
            continue;
        const bool stressed = i < in.stressed.size() && in.stressed[i];
        if (!stressed)
            b.falsePositives++;
        b.actionCost += stressed ? c : c * FP_MULT;
    }

    b.reward = W_LEGIT * b.legitFrac
             - W_VICTIM * std::max(0.0, b.victimLoad - VICTIM_HEADROOM)
             - W_QUEUE * b.queue
             - W_COLLATERAL * b.collateral
             - W_FLAP * in.routeChanges
             - b.actionCost;
    return b;
}

} // namespace ns3
#endif
