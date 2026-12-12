// Unit test for sim/ns3/reward_math.h (no ns-3 needed):
//   c++ -std=c++17 -I sim/ns3 tests/test_reward_math.cpp -o /tmp/trm && /tmp/trm
// Checks that each action wins in the regime it is meant for.
#include "reward_math.h"
#include <cstdio>
#include <cstdlib>
using namespace ns3;

static int fails = 0;
static void expect(bool ok, const char* what)
{
    std::printf("%s %s\n", ok ? "[PASS]" : "[FAIL]", what);
    if (!ok) fails++;
}

// One stressed entry router filtering an attack of intensity i
// (fraction of victim capacity); keep = fraction of attack let through.
static double Filter(double i, Action a, double keep, double legitFrac = 1.0)
{
    RewardInputs in;
    in.legitSentBytes = 1e6;
    in.legitDelivBytes = legitFrac * 1e6;
    in.victimCapacityPkts = 1000;
    in.attackDelivPkts = i * keep * 1000;
    in.meanQueue = 0;
    in.actions.assign(14, Action::NONE);
    in.stressed.assign(14, false);
    in.actions[0] = a;
    in.stressed[0] = true;
    return ComputeRewardFromInputs(in).reward;
}

static Action Best(double i)
{
    const double r[4] = {Filter(i, Action::NONE, 1.0), Filter(i, Action::RATE_LIMIT, 0.5),
                         Filter(i, Action::THROTTLE, 0.1), Filter(i, Action::DROP, 0.0)};
    int b = 0;
    for (int k = 1; k < 4; ++k)
        if (r[k] > r[b]) b = k;
    return static_cast<Action>(b);
}

int main()
{
    expect(Best(0.02) == Action::NONE, "tiny attack (below headroom): Allow");
    expect(Best(0.12) == Action::RATE_LIMIT, "low-rate attack: Rate-limit");
    expect(Best(0.40) == Action::THROTTLE, "medium attack: Throttle");
    expect(Best(1.00) == Action::DROP, "full-rate attack: Drop");

    // False positive: acting at an unstressed router costs FP_MULT x more.
    RewardInputs q;
    q.legitSentBytes = q.legitDelivBytes = 1e6;
    q.victimCapacityPkts = 1000;
    q.actions.assign(14, Action::NONE);
    q.stressed.assign(14, false);
    const double quiet = ComputeRewardFromInputs(q).reward;
    q.actions[3] = Action::DROP;
    RewardBreakdown fp = ComputeRewardFromInputs(q);
    expect(fp.falsePositives == 1 && fp.reward < quiet - COST_DROP * (FP_MULT - 0.5),
           "Drop at a quiet router is a penalised false positive");

    // Reroute that recovers legit delivery beats doing nothing.
    RewardInputs f = q;
    f.actions.assign(14, Action::NONE);
    f.stressed[5] = true;
    f.legitDelivBytes = 0.73e6;
    const double congested = ComputeRewardFromInputs(f).reward;
    f.actions[5] = Action::REROUTE;
    f.legitDelivBytes = 1.0e6;
    expect(ComputeRewardFromInputs(f).reward > congested, "Reroute that relieves congestion is rewarded");

    std::printf("%d failure(s)\n", fails);
    return fails ? EXIT_FAILURE : EXIT_SUCCESS;
}
