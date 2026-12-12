#ifndef SIM_CONTROLLER_H
#define SIM_CONTROLLER_H

// ===================================================================
// SimController — one RL episode of the SHIELD environment.
//
//   Reset(cfg)    : build NSFNET, traffic, attack, defense state.
//   StepOnce(a)   : apply 14 actions, run 100 ms, return obs/reward/info.
//
// Two-tier defense: the fast tier (fast_tier.h) runs every 10 ms inside
// the simulation; MARL actions arrive every 100 ms and take precedence.
// ===================================================================

#include "ns3/core-module.h"
#include "ns3/simulator.h"
#include "ns3/applications-module.h"

#include "nsfnet-topology.h"
#include "defense_state.h"
#include "telemetry_collector.h"
#include "fast_tier.h"
#include "reward_computation.h"
#include "attack-scenario-config.h"
#include "benign-traffic-app.h"
#include "enforcement_state.h"
#include "reroute_manager.h"
#include "shield_verbose.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace ns3 {

// Per-episode configuration.  Negative values = draw at random.
struct EpisodeConfig
{
    int entry = -1;
    int target = -1;
    int flavor = -1;              // 0 UDP, 1 TCP SYN, 2 ICMP
    double intensity = -1.0;      // fraction of last-hop link capacity
    double attackStart = -1.0;    // seconds
    double attackDuration = -1.0; // seconds
    int attack = -1;              // 1 = attack this episode, 0 = none
    int flash = -1;               // 1 = legit flash crowd, 0 = none
    double flashStart = -1.0;
    double flashDuration = -1.0;
    int steps = -1;               // 100 ms steps per episode (default 200)
    int fastTier = -1;            // 1 on / 0 off (default on)
    int trace = 0;                // 1 = per-step routing/packet-path trace in info
    int attackPattern = 0;        // 0 constant, 1 pulsing, 2 ramp (flood_shape.h)

    double pAttack = 0.85;        // probabilities used when drawing
    double pFlash = 0.25;
};

struct StepInfo
{
    double t = 0.0;
    double legitFrac = 1.0;
    double victimLoad = 0.0;
    double queue = 0.0;
    double actionCost = 0.0;
    uint32_t falsePositives = 0;
    uint32_t fastTierEngaged = 0;
    uint32_t rerouteRequested = 0;
    uint32_t rerouteAccepted = 0;
    bool attackActive = false;
    bool flashActive = false;
    double legitDelayMs = 0.0;
    uint64_t legitSent = 0, legitDeliv = 0, attackSent = 0, attackDeliv = 0;
    uint64_t attackMitigated = 0, legitMitigated = 0;

    // Opt-in trace (reset {"trace":1}): routing in force and packets sent
    // over each router-router link during this step (real Tx counts).
    bool trace = false;
    std::vector<uint32_t> rerouteRouters;   // accepted Reroute requests
    std::vector<uint32_t> nextHops;         // next hop toward the target
    std::map<std::pair<uint32_t, uint32_t>, uint64_t> legitLinks, attackLinks;
};

struct EpisodeSummary
{
    int entry = 0, target = 0, flavor = 0, pattern = 0;
    bool attack = false, flash = false;
    double intensity = 0.0, attackStart = 0.0, attackEnd = 0.0;
    double detectionRate = 0.0;     // attack pkts mitigated / sent
    double falsePositiveRate = 0.0; // legit pkts mitigated / sent
    double survival = 0.0;          // legit delivery during / before attack
    double legitDelivered = 0.0;    // whole episode
    double attackReached = 0.0;     // attack pkts at victim / sent
    double meanLegitDelayMs = 0.0;
    double mttdFastMs = -1.0;       // fast-tier detection time
    double mttMarlMs = -1.0;        // first MARL mitigation of attack pkts
    uint32_t fastTierTriggers = 0;
    double totalReward = 0.0;
};

class SimController
{
public:

    SimController()
    {
        RngSeedManager::SetSeed(12345);
        const char* runEnv = std::getenv("SHIELD_RUN");
        RngSeedManager::SetRun(runEnv ? static_cast<uint64_t>(std::atoi(runEnv)) : 1);

        const char* scaleEnv = std::getenv("SHIELD_LINK_SCALE");
        if (scaleEnv)
            m_linkScale = std::max(0.01, std::atof(scaleEnv));

        // SHIELD_BG_LOAD: multiplies steady legit (background) traffic,
        // used by the sensitivity analysis.  Default 1.0.
        if (const char* loadEnv = std::getenv("SHIELD_BG_LOAD"))
            m_loadScale = std::max(0.0, std::atof(loadEnv));
    }

    // 0 = UDP, 1 = TCP SYN, 2 = ICMP.  Invalid entries ignored.
    void SetAllowedFlavors(const std::vector<int>& flavors)
    {
        std::vector<int> valid;
        for (int f : flavors)
        {
            if (f >= 0 && f <= 2 && std::find(valid.begin(), valid.end(), f) == valid.end())
                valid.push_back(f);
            else
                std::cerr << "[Flavors] Ignoring invalid/duplicate flavor " << f << std::endl;
        }
        if (!valid.empty())
            m_allowedFlavors = valid;
    }

    double LinkScale() const { return m_linkScale; }

    // ============================================================
    // RESET
    // ============================================================

    std::vector<std::vector<double>> Reset(const EpisodeConfig& cfgIn = EpisodeConfig{})
    {
        Simulator::Destroy();
        m_rerouteManager.reset();
        ResetDefenseState();
        g_enforcementState.fill(0);

        // ---- draw EVERYTHING first (fixed order keeps scenarios paired
        //      across policies), then apply overrides ----
        Ptr<UniformRandomVariable> rng = CreateObject<UniformRandomVariable>();
        const uint32_t nR = N_ROUTERS;

        uint32_t entry = rng->GetInteger(0, nR - 1);
        uint32_t target = rng->GetInteger(0, nR - 2);
        if (target >= entry)
            target++;
        uint32_t typeIdx = rng->GetInteger(0, m_allowedFlavors.size() - 1);
        // log-uniform over [0.1, 1.0]: low-rate attacks are more common
        double intensity = std::pow(10.0, rng->GetValue(-1.0, 0.0));
        double start = rng->GetValue(3.0, 7.0);
        double durU = rng->GetValue(0.0, 1.0);
        bool attackOn = rng->GetValue(0.0, 1.0) < cfgIn.pAttack;
        bool flashOn = rng->GetValue(0.0, 1.0) < cfgIn.pFlash;
        double flashStart = rng->GetValue(4.0, 10.0);
        double flashDur = rng->GetValue(3.0, 5.0);

        m_steps = cfgIn.steps > 0 ? cfgIn.steps : 200;
        const double episodeSec = m_steps * 0.1;

        if (cfgIn.entry >= 0) entry = cfgIn.entry % nR;
        if (cfgIn.target >= 0) target = cfgIn.target % nR;
        if (target == entry) target = (entry + 1) % nR;

        int typeVal = m_allowedFlavors[typeIdx];
        if (cfgIn.flavor >= 0 && cfgIn.flavor <= 2) typeVal = cfgIn.flavor;
        if (cfgIn.intensity > 0.0) intensity = std::min(1.0, cfgIn.intensity);
        if (cfgIn.attackStart >= 0.0) start = cfgIn.attackStart;
        if (cfgIn.attack >= 0) attackOn = cfgIn.attack != 0;
        if (cfgIn.flash >= 0) flashOn = cfgIn.flash != 0;
        if (cfgIn.flashStart >= 0.0) flashStart = cfgIn.flashStart;
        if (cfgIn.flashDuration > 0.0) flashDur = cfgIn.flashDuration;

        // Attack ends at least 3 s before the episode ends (recovery).
        const double maxDur = std::max(1.0, episodeSec - 3.0 - start);
        double duration = std::min(maxDur, 5.0 + durU * std::max(0.0, maxDur - 5.0));
        if (cfgIn.attackDuration > 0.0) duration = std::min(cfgIn.attackDuration, episodeSec - start);
        flashDur = std::min(flashDur, std::max(0.5, episodeSec - flashStart));

        g_fastTierEnabled = cfgIn.fastTier != 0;
        m_trace = cfgIn.trace == 1;
        m_prevLegitLinks.clear();
        m_prevAttackLinks.clear();

        m_entryRouterId = entry;
        m_targetRouterId = target;
        m_flavor = typeVal;
        m_attackOn = attackOn;
        m_attackStart = start;
        m_attackEnd = start + duration;
        m_intensity = intensity;
        m_flashOn = flashOn;

        // ---- topology / telemetry ----
        m_topo = BuildNsfnetTopology(m_linkScale);
        InitializeTelemetry(m_topo);

        g_targetNode = target;
        Ptr<Ipv4> tIpv4 = m_topo.nodes.Get(target)->GetObject<Ipv4>();
        for (uint32_t i = 1; i < tIpv4->GetNInterfaces(); ++i)
            for (uint32_t a = 0; a < tIpv4->GetNAddresses(i); ++a)
                g_targetAddrs.insert(tIpv4->GetAddress(i, a).GetLocal().Get());

        // UDP sinks on every router (absorb legit/UDP traffic instead of
        // generating ICMP port-unreachable storms).
        PacketSinkHelper sink("ns3::UdpSocketFactory",
                              InetSocketAddress(Ipv4Address::GetAny(), 9));
        ApplicationContainer sinks = sink.Install(m_topo.nodes);
        sinks.Start(Seconds(0.0));

        // ---- legit traffic ----
        LegitTrafficConfig lcfg;
        lcfg.linkScale = m_linkScale;
        lcfg.loadScale = m_loadScale;
        lcfg.flashCrowd = flashOn;
        lcfg.flashStart = flashStart;
        lcfg.flashDuration = flashDur;
        lcfg.stopTime = episodeSec + 1.0;
        Ptr<UniformRandomVariable> trafficRng = CreateObject<UniformRandomVariable>();
        LegitTrafficSummary legit = SeedLegitTraffic(m_topo, entry, target, trafficRng, lcfg);
        m_flashStart = legit.flashStart;
        m_flashEnd = legit.flashEnd;

        // ---- attack ----
        AttackFlavor flavor = typeVal == 0 ? AttackFlavor::UDP_FLOOD
                            : typeVal == 1 ? AttackFlavor::TCP_SYN_FLOOD
                                           : AttackFlavor::ICMP_FLOOD;

        // Victim capacity per 100 ms window, in MTU packets, of the link
        // the attack intensity is defined on.
        auto [lastHop, rate] = GetLastHopInfo(m_topo, entry, target);
        (void)lastHop;
        m_victimCapacityPkts = rate.GetBitRate() / (1500.0 * 8.0) * 0.1;

        if (attackOn)
        {
            FloodShape shape;
            shape.pattern = std::min(2, std::max(0, cfgIn.attackPattern));
            LaunchAttack(m_topo, entry, target, flavor, intensity,
                         Seconds(start), Seconds(duration), m_linkScale, shape);
        }
        m_pattern = std::min(2, std::max(0, cfgIn.attackPattern));

        Ipv4GlobalRoutingHelper::PopulateRoutingTables();
        m_rerouteManager = std::make_unique<RerouteManager>(m_topo, m_targetRouterId);
        for (uint32_t r = 0; r < nR; ++r)
        {
            const double normal = m_rerouteManager->NormalLinkRate(r);
            g_detourRatio[r] = normal > 0
                ? std::min(1.0, m_rerouteManager->DetourBottleneck(r) / normal) : 0.0;
            g_hopsToTarget[r] = m_rerouteManager->HopsToTarget(r);
        }
        UpdateObsNextHops();

        std::cout << "[Scenario] entry=" << entry << " target=" << target
                  << " type=" << typeVal
                  << " attack=" << (attackOn ? 1 : 0)
                  << " intensity=" << intensity
                  << " start=" << start << "s dur=" << duration << "s"
                  << " flash=" << (flashOn ? 1 : 0)
                  << " steps=" << m_steps
                  << " pattern=" << cfgIn.attackPattern
                  << " fast_tier=" << (g_fastTierEnabled ? 1 : 0)
                  << " scale=" << m_linkScale << std::endl;
        std::cout << "[Traffic] " << legit.text << std::endl;

        // ---- fast tier (10 ms) ----
        Simulator::Schedule(Seconds(FAST_TICK_SEC), &FastTierTick, &m_topo,
                            Seconds(episodeSec));

        m_stepCount = 0;
        m_stopEvent = EventId();
        m_preSent = m_preDeliv = m_durSent = m_durDeliv = 0.0;
        m_firstMarlMitigation = -1.0;
        m_totalReward = 0.0;

        auto obs = ComputeObservation(m_topo);
        g_window.Clear();
        return obs;
    }

    // ============================================================
    // STEP
    // ============================================================

    struct StepResult
    {
        std::vector<std::vector<double>> obs;
        double reward;
        bool done;
        StepInfo info;
    };

    StepResult StepOnce(const std::vector<int>& rawActions)
    {
        NS_ASSERT(rawActions.size() == m_topo.nodes.GetN());

        std::vector<int> eff = rawActions;
        for (int& a : eff)
            if (a < 0 || a > 4) a = 0;

        // DEBUG: SHIELD_FORCE_REROUTE_ROUTER=<id>[,<id>...] forces action 4
        if (const char* force = std::getenv("SHIELD_FORCE_REROUTE_ROUTER"))
        {
            std::stringstream ss(force);
            std::string tok;
            while (std::getline(ss, tok, ','))
            {
                char* end = nullptr;
                long r = std::strtol(tok.c_str(), &end, 10);
                if (end != tok.c_str() && r >= 0 && r < static_cast<long>(eff.size()))
                    eff[r] = 4;
            }
        }

        // MARL has final authority over the fast tier.
        const uint32_t engaged = FastTierOnMarlStep();

        for (uint32_t i = 0; i < eff.size() && i < g_enforcementState.size(); ++i)
            g_enforcementState[i] = eff[i];

        std::vector<Action> actions(eff.size(), Action::NONE);
        for (uint32_t i = 0; i < eff.size(); ++i)
            actions[i] = static_cast<Action>(eff[i]);

        const auto activeBefore = g_rerouteActive;
        if (m_rerouteManager)
        {
            const auto before = m_rerouteManager->CurrentNextHops();
            m_rerouteManager->ApplyActions(eff);
            if (m_rerouteManager->CurrentNextHops() != before)
                NotifyRouteChange(Simulator::Now().GetSeconds());
        }
        UpdateObsNextHops();
        g_routeChangesThisStep = 0;
        for (uint32_t r = 0; r < g_rerouteActive.size(); ++r)
            if (g_rerouteActive[r] != activeBefore[r])
                g_routeChangesThisStep++;

        g_marlMitigatedAttackThisWindow = 0;

        Simulator::Cancel(m_stopEvent);
        m_stopEvent = Simulator::Schedule(MilliSeconds(100), &Simulator::Stop);
        Simulator::Run();

        StepResult res;
        res.obs = ComputeObservation(m_topo);
        RewardBreakdown b = ComputeReward(m_topo, actions, res.obs, m_victimCapacityPkts);
        res.reward = b.reward;
        m_totalReward += b.reward;

        const double t = Simulator::Now().GetSeconds();
        StepInfo& in = res.info;
        in.t = t;
        in.legitFrac = b.legitFrac;
        in.victimLoad = b.victimLoad;
        in.queue = b.queue;
        in.actionCost = b.actionCost;
        in.falsePositives = b.falsePositives;
        in.fastTierEngaged = engaged;
        in.rerouteRequested = m_rerouteManager ? m_rerouteManager->LastRequested().size() : 0;
        in.rerouteAccepted = m_rerouteManager ? m_rerouteManager->LastAccepted().size() : 0;
        in.attackActive = m_attackOn && t > m_attackStart && t - 0.1 < m_attackEnd;
        in.flashActive = m_flashOn && t > m_flashStart && t - 0.1 < m_flashEnd;
        in.legitDelayMs = g_window.legitDelivPkts
            ? 1000.0 * g_window.legitDelaySum / g_window.legitDelivPkts : 0.0;
        in.legitSent = g_window.legitSentBytes;
        in.legitDeliv = g_window.legitDelivBytes;
        in.attackSent = g_window.attackSentPkts;
        in.attackDeliv = g_window.attackDelivPkts;
        in.attackMitigated = g_window.attackMitigated;
        in.legitMitigated = g_window.legitMitigated;
        if (m_trace)
        {
            in.trace = true;
            if (m_rerouteManager)
            {
                in.rerouteRouters = m_rerouteManager->LastAccepted();
                in.nextHops = m_rerouteManager->CurrentNextHops();
            }
            auto diff = [](const std::map<std::pair<uint32_t, uint32_t>, uint64_t>& cur,
                           std::map<std::pair<uint32_t, uint32_t>, uint64_t>& prev) {
                std::map<std::pair<uint32_t, uint32_t>, uint64_t> d;
                for (const auto& kv : cur)
                {
                    auto it = prev.find(kv.first);
                    const uint64_t p = it == prev.end() ? 0 : it->second;
                    if (kv.second > p) d[kv.first] = kv.second - p;
                }
                prev = cur;
                return d;
            };
            in.legitLinks = diff(g_legitToTargetTxByLink, m_prevLegitLinks);
            in.attackLinks = diff(g_attackTxByLink, m_prevAttackLinks);
        }

        // survival bookkeeping (legit delivery before vs during attack)
        if (t > 1.0 && t <= m_attackStart)
        {
            m_preSent += g_window.legitSentBytes;
            m_preDeliv += g_window.legitDelivBytes;
        }
        else if (in.attackActive)
        {
            m_durSent += g_window.legitSentBytes;
            m_durDeliv += g_window.legitDelivBytes;
        }
        if (m_firstMarlMitigation < 0.0 && in.attackActive &&
            g_marlMitigatedAttackThisWindow > 0)
        {
            m_firstMarlMitigation = t;
        }

        g_episode.Add(g_window);
        g_window.Clear();

        res.done = (++m_stepCount >= static_cast<uint32_t>(m_steps));
        if (res.done)
        {
            m_summary = BuildSummary();
            PrintSummary(m_summary);
            if (ShieldVerbose())
                PrintAttackPathTrace(m_entryRouterId, m_targetRouterId);
        }
        return res;
    }

    // ------------------------------------------------------------

    const EpisodeSummary& LastSummary() const { return m_summary; }
    const Topology& GetTopology() const { return m_topo; }
    RerouteManager* GetRerouteManager() { return m_rerouteManager.get(); }
    uint32_t EntryRouter() const { return m_entryRouterId; }
    uint32_t TargetRouter() const { return m_targetRouterId; }
    double AttackStart() const { return m_attackStart; }
    double AttackEnd() const { return m_attackEnd; }

private:

    void UpdateObsNextHops()
    {
        g_obsNextHop.fill(UINT32_MAX);
        if (!m_rerouteManager)
            return;
        const auto nh = m_rerouteManager->CurrentNextHops();
        for (uint32_t r = 0; r < nh.size() && r < g_obsNextHop.size(); ++r)
        {
            g_obsNextHop[r] = (r == m_targetRouterId) ? UINT32_MAX : nh[r];
            g_rerouteActive[r] = 0.0;
        }
        // Path capacity (MTU packets/s) along the forwarding tree in force.
        for (uint32_t r = 0; r < nh.size() && r < g_pathCapacityPkts.size(); ++r)
        {
            double w = 0.0;
            uint32_t cur = r, hops = 0;
            if (r != m_targetRouterId)
            {
                w = 1e300;
                while (cur != m_targetRouterId && hops++ <= nh.size() &&
                       cur < nh.size() && nh[cur] != RerouteManager::NONE)
                {
                    w = std::min(w, m_rerouteManager->LinkRate(cur, nh[cur]));
                    cur = nh[cur];
                }
                if (cur != m_targetRouterId)
                    w = 0.0;
            }
            g_pathCapacityPkts[r] = w / (1500.0 * 8.0);
        }
        // Flag only the routers whose OWN reroute request is in force;
        // routers whose next hop moved passively (their old shortest path
        // ran through a rerouting router) are not flagged or charged.
        for (uint32_t r : m_rerouteManager->LastAccepted())
            if (r < g_rerouteActive.size())
                g_rerouteActive[r] = 1.0;
    }

    EpisodeSummary BuildSummary() const
    {
        EpisodeSummary s;
        s.entry = m_entryRouterId;
        s.target = m_targetRouterId;
        s.flavor = m_flavor;
        s.pattern = m_pattern;
        s.attack = m_attackOn;
        s.flash = m_flashOn;
        s.intensity = m_intensity;
        s.attackStart = m_attackStart;
        s.attackEnd = m_attackEnd;
        const TrafficCounters& e = g_episode;
        s.detectionRate = e.attackSentPkts ? double(e.attackMitigated) / e.attackSentPkts : 0.0;
        s.falsePositiveRate = e.legitSentPkts ? double(e.legitMitigated) / e.legitSentPkts : 0.0;
        const double pre = m_preSent > 0 ? m_preDeliv / m_preSent : 1.0;
        const double dur = m_durSent > 0 ? m_durDeliv / m_durSent : pre;
        s.survival = pre > 0 ? std::min(1.0, dur / pre) : 0.0;
        s.legitDelivered = e.legitSentBytes ? double(e.legitDelivBytes) / e.legitSentBytes : 1.0;
        s.attackReached = e.attackSentPkts ? double(e.attackDelivPkts) / e.attackSentPkts : 0.0;
        s.meanLegitDelayMs = e.legitDelivPkts ? 1000.0 * e.legitDelaySum / e.legitDelivPkts : 0.0;
        if (m_attackOn && g_firstFastTierTime >= m_attackStart)
            s.mttdFastMs = 1000.0 * (g_firstFastTierTime - m_attackStart);
        if (m_firstMarlMitigation >= 0.0)
            s.mttMarlMs = 1000.0 * (m_firstMarlMitigation - m_attackStart);
        s.fastTierTriggers = g_fastTierTriggers;
        s.totalReward = m_totalReward;
        return s;
    }

    static void PrintSummary(const EpisodeSummary& s)
    {
        std::cout << std::fixed << std::setprecision(3)
                  << "[Episode] reward=" << s.totalReward
                  << " detection=" << s.detectionRate
                  << " fpr=" << s.falsePositiveRate
                  << " survival=" << s.survival
                  << " legit_delivered=" << s.legitDelivered
                  << " attack_reached=" << s.attackReached
                  << " delay_ms=" << s.meanLegitDelayMs
                  << " mttd_fast_ms=" << s.mttdFastMs
                  << " mtt_marl_ms=" << s.mttMarlMs
                  << " fast_triggers=" << s.fastTierTriggers
                  << std::defaultfloat << std::endl;
    }

    Topology m_topo;
    double m_linkScale = 1.0;
    double m_loadScale = 1.0;
    int m_steps = 200;
    uint32_t m_stepCount = 0;
    uint32_t m_entryRouterId = 0;
    uint32_t m_targetRouterId = 0;
    int m_flavor = 0;
    bool m_attackOn = true;
    bool m_trace = false;
    int m_pattern = 0;
    std::map<std::pair<uint32_t, uint32_t>, uint64_t> m_prevLegitLinks, m_prevAttackLinks;
    bool m_flashOn = false;
    double m_intensity = 0.0;
    double m_attackStart = 0.0, m_attackEnd = 0.0;
    double m_flashStart = -1.0, m_flashEnd = -1.0;
    double m_victimCapacityPkts = 1.0;
    double m_preSent = 0, m_preDeliv = 0, m_durSent = 0, m_durDeliv = 0;
    double m_firstMarlMitigation = -1.0;
    double m_totalReward = 0.0;
    EpisodeSummary m_summary;
    EventId m_stopEvent;
    std::vector<int> m_allowedFlavors = {0, 1, 2};
    std::unique_ptr<RerouteManager> m_rerouteManager;
};

} // namespace ns3

#endif
