#ifndef VALIDATE_REROUTE_H
#define VALIDATE_REROUTE_H

// ===================================================================
// Reroute validation (checklist stages 1-8).
//
//   ./ns3 run "shield validate"
//
// Every check prints PASS/FAIL.  Path evidence comes from per-link
// packet counters filled by the Ipv4 Tx trace on every router
// (g_attackTxByLink, g_legitToTargetTxByLink): these count real packets
// leaving router A toward router B, not route-table entries.
//
// Each "phase" runs a number of 100 ms steps with fixed actions.  The
// first step of a phase is a warm-up (queues drain from the previous
// routing state) and is not counted.
// ===================================================================

#include "sim_controller.h"

#include <functional>
#include <map>
#include <queue>
#include <set>
#include <sstream>

namespace ns3 {
namespace validate {

static int g_pass = 0, g_fail = 0;

inline void Check(bool ok, const std::string& what, const std::string& detail = "")
{
    (ok ? g_pass : g_fail)++;
    std::cout << (ok ? "  [PASS] " : "  [FAIL] ") << what;
    if (!detail.empty())
        std::cout << "  (" << detail << ")";
    std::cout << std::endl;
}

using LinkMap = std::map<std::pair<uint32_t, uint32_t>, uint64_t>;

struct PhaseStats
{
    LinkMap attackLinks;   // attack packets per link
    LinkMap legitLinks;    // legit packets to the target per link
    uint64_t attackSent = 0, attackDeliv = 0;
    double legitSent = 0, legitDeliv = 0;   // bytes
    double delayMsSum = 0;                  // per-step mean delay, summed
    uint32_t delaySteps = 0;
    uint64_t legitQueueDrops = 0, attackQueueDrops = 0;
    double legitFrac() const { return legitSent > 0 ? legitDeliv / legitSent : 1.0; }
    double attackReach() const { return attackSent ? double(attackDeliv) / attackSent : 0.0; }
    double delayMs() const { return delaySteps ? delayMsSum / delaySteps : 0.0; }
    uint64_t A(uint32_t a, uint32_t b) const
    {
        auto it = attackLinks.find({a, b});
        return it == attackLinks.end() ? 0 : it->second;
    }
    uint64_t L(uint32_t a, uint32_t b) const
    {
        auto it = legitLinks.find({a, b});
        return it == legitLinks.end() ? 0 : it->second;
    }
};

inline LinkMap Diff(const LinkMap& now, const LinkMap& before)
{
    LinkMap d;
    for (const auto& kv : now)
    {
        auto it = before.find(kv.first);
        uint64_t b = it == before.end() ? 0 : it->second;
        if (kv.second > b)
            d[kv.first] = kv.second - b;
    }
    return d;
}

// Run `steps` steps with `actions`; the first is a warm-up.
inline PhaseStats RunPhase(SimController& c, const std::vector<int>& actions, int steps)
{
    c.StepOnce(actions);   // warm-up
    const LinkMap a0 = g_attackTxByLink, l0 = g_legitToTargetTxByLink;
    const TrafficCounters e0 = g_episode;
    PhaseStats s;
    for (int i = 1; i < steps; ++i)
    {
        auto r = c.StepOnce(actions);
        s.attackSent += r.info.attackSent;
        s.attackDeliv += r.info.attackDeliv;
        s.legitSent += r.info.legitSent;
        s.legitDeliv += r.info.legitDeliv;
        if (r.info.legitDelayMs > 0)
        {
            s.delayMsSum += r.info.legitDelayMs;
            s.delaySteps++;
        }
    }
    s.attackLinks = Diff(g_attackTxByLink, a0);
    s.legitLinks = Diff(g_legitToTargetTxByLink, l0);
    s.legitQueueDrops = g_episode.legitQueueDrops - e0.legitQueueDrops;
    s.attackQueueDrops = g_episode.attackQueueDrops - e0.attackQueueDrops;
    return s;
}

// Hop-by-hop path of the bulk of the attack: from `from`, follow the
// out-link carrying the most attack packets.
inline std::vector<uint32_t> DominantPath(const LinkMap& links, uint32_t from, uint32_t to)
{
    std::vector<uint32_t> path{from};
    std::set<uint32_t> seen{from};
    uint32_t cur = from;
    while (cur != to && path.size() <= N_ROUTERS)
    {
        uint64_t best = 0;
        uint32_t next = UINT32_MAX;
        for (const auto& kv : links)
            if (kv.first.first == cur && kv.second > best && !seen.count(kv.first.second))
            {
                best = kv.second;
                next = kv.first.second;
            }
        if (next == UINT32_MAX)
            break;
        path.push_back(next);
        seen.insert(next);
        cur = next;
    }
    return path;
}

inline std::string PathStr(const std::vector<uint32_t>& p)
{
    std::ostringstream o;
    for (size_t i = 0; i < p.size(); ++i)
        o << (i ? "->" : "") << p[i];
    return o.str();
}

inline std::vector<uint32_t> NextHopPath(const std::vector<uint32_t>& nh, uint32_t from, uint32_t to)
{
    std::vector<uint32_t> p{from};
    uint32_t cur = from;
    while (cur != to && p.size() <= N_ROUTERS && cur < nh.size() && nh[cur] != RerouteManager::NONE)
    {
        cur = nh[cur];
        p.push_back(cur);
    }
    return p;
}

inline std::vector<int> BfsDist(const Topology& t, uint32_t target)
{
    std::vector<int> d(t.nodes.GetN(), -1);
    std::queue<uint32_t> q;
    d[target] = 0;
    q.push(target);
    while (!q.empty())
    {
        uint32_t u = q.front();
        q.pop();
        for (const auto& nb : t.neighborMap.at(u))
            if (d[nb.neighborId] < 0)
            {
                d[nb.neighborId] = d[u] + 1;
                q.push(nb.neighborId);
            }
    }
    return d;
}

// Path from `from` to `to` avoiding the edge (from, avoid)?
inline bool HasPathAvoiding(const Topology& t, uint32_t from, uint32_t avoid, uint32_t to)
{
    std::vector<bool> seen(t.nodes.GetN(), false);
    std::queue<uint32_t> q;
    q.push(from);
    seen[from] = true;
    while (!q.empty())
    {
        uint32_t u = q.front();
        q.pop();
        if (u == to)
            return true;
        for (const auto& nb : t.neighborMap.at(u))
        {
            if (u == from && nb.neighborId == avoid)
                continue;
            if (!seen[nb.neighborId])
            {
                seen[nb.neighborId] = true;
                q.push(nb.neighborId);
            }
        }
    }
    return false;
}

inline EpisodeConfig AttackCfg(int entry, int target, int flavor, double intensity)
{
    EpisodeConfig c;
    c.entry = entry;
    c.target = target;
    c.flavor = flavor;
    c.intensity = intensity;
    c.attack = 1;
    c.flash = 0;
    c.attackStart = 1.0;
    c.attackDuration = 30.0;
    c.steps = 200;
    c.fastTier = 0;   // keep the comparison about routing only
    return c;
}

inline std::vector<int> Acts(std::initializer_list<uint32_t> rr, int action = 4)
{
    std::vector<int> a(N_ROUTERS, 0);
    for (uint32_t r : rr)
        a[r] = action;
    return a;
}

// ---------------------------------------------------------------
// Stage 1: topology
// ---------------------------------------------------------------
inline void Stage1(SimController& c)
{
    std::cout << "\n=== Stage 1: topology ===" << std::endl;
    EpisodeConfig cfg = AttackCfg(11, 12, 0, 0.3);
    c.Reset(cfg);
    const Topology& t = c.GetTopology();
    Check(t.nodes.GetN() == 14, "14 routers created", std::to_string(t.nodes.GetN()));
    Check(t.edges.size() == 21, "21 links created", std::to_string(t.edges.size()));

    uint32_t degSum = 0;
    for (uint32_t r = 0; r < 14; ++r)
        degSum += t.neighborMap.at(r).size();
    Check(degSum == 42, "every link wired in both directions", "degree sum " + std::to_string(degSum));

    Check(c.EntryRouter() < 14 && c.TargetRouter() < 14 && c.EntryRouter() != c.TargetRouter(),
          "entry and target valid and distinct",
          std::to_string(c.EntryRouter()) + " -> " + std::to_string(c.TargetRouter()));

    // For every target: every router's global next hop is on a BFS
    // shortest path, and every router has an alternative first hop.
    bool allShortest = true, allAlt = true;
    std::string bad;
    for (uint32_t tgt = 0; tgt < 14; ++tgt)
    {
        EpisodeConfig q;
        q.target = tgt;
        q.entry = (tgt + 1) % 14;
        q.attack = 0;
        q.flash = 0;
        q.steps = 5;
        c.Reset(q);
        const Topology& tt = c.GetTopology();
        auto d = BfsDist(tt, tgt);
        RerouteManager* rm = c.GetRerouteManager();
        for (uint32_t r = 0; r < 14; ++r)
        {
            if (r == tgt)
                continue;
            uint32_t nh = rm->GetGlobalNextHop(r);
            if (nh == RerouteManager::NONE || d[nh] + 1 != d[r])
            {
                allShortest = false;
                bad += " " + std::to_string(r) + "->" + std::to_string(tgt);
            }
            if (!HasPathAvoiding(tt, r, nh, tgt))
                allAlt = false;
        }
    }
    Check(allShortest, "global routing next hop is a BFS shortest-path hop (all 14 targets)", bad);
    Check(allAlt, "every router has a path to every target avoiding its normal next hop");
}

// ---------------------------------------------------------------
// Stages 2-4: decision, connectivity, installed routes
// ---------------------------------------------------------------
inline void CheckRoutesMatchTree(RerouteManager* rm, uint32_t target, const std::string& ctx)
{
    auto nh = rm->CurrentNextHops();
    auto routes = rm->DescribeOwnedRoutes();
    const size_t nAddr = rm->TargetAddresses().size();
    bool countOk = routes.size() == 13 * nAddr;
    bool hopsOk = true, destOk = true, ifOk = true;
    std::set<uint32_t> tgtAddrs;
    for (const auto& a : rm->TargetAddresses())
        tgtAddrs.insert(a.Get());
    for (const auto& r : routes)
    {
        if (r.router == target || r.neighbor < 0 || static_cast<uint32_t>(r.neighbor) != nh[r.router])
            hopsOk = false;
        if (!tgtAddrs.count(r.dest.Get()))
            destOk = false;
        if (r.interface == 0)
            ifOk = false;
    }
    Check(countOk, ctx + ": one host route per (router, target address)",
          std::to_string(routes.size()) + " routes, " + std::to_string(nAddr) + " target addrs");
    Check(hopsOk, ctx + ": every installed gateway is the planned next hop");
    Check(destOk, ctx + ": every installed route points to a target address");
    Check(ifOk, ctx + ": every route uses a real (non-loopback) interface");
}

inline void Stage2to4(SimController& c)
{
    std::cout << "\n=== Stage 2: reroute decision ===" << std::endl;
    const uint32_t entry = 11, target = 12;
    c.Reset(AttackCfg(entry, target, 0, 0.3));
    RerouteManager* rm = c.GetRerouteManager();
    const uint32_t orig = rm->GetGlobalNextHop(entry);
    Check(orig == 12, "original next hop of router 11 toward 12 identified", std::to_string(orig));

    c.StepOnce(Acts({entry}));
    Check(rm->LastRequested().size() == 1 && rm->LastRequested()[0] == entry,
          "manager sees the reroute request from router 11");
    Check(rm->LastAccepted().size() == 1 && rm->LastAccepted()[0] == entry, "request accepted");
    auto nh = rm->CurrentNextHops();
    Check(nh[entry] != orig && nh[entry] != RerouteManager::NONE,
          "alternative next hop differs from the original",
          std::to_string(orig) + " -> " + std::to_string(nh[entry]));
    std::cout << "    detour path: " << PathStr(NextHopPath(nh, entry, target)) << std::endl;

    std::cout << "\n=== Stage 3: connectivity ===" << std::endl;
    Check(rm->CurrentTreeReachesTarget(), "detour tree connects all 14 routers to the target");

    // Target 12 has neighbours 5, 11, 13.  Rerouting all three would cut
    // the target off: at least one must be rejected.
    c.StepOnce(Acts({5, 11, 13}));
    Check(!rm->LastRejected().empty(), "request set that would disconnect the target is (partly) rejected",
          "accepted " + std::to_string(rm->LastAccepted().size()) +
              ", rejected " + std::to_string(rm->LastRejected().size()));
    Check(rm->CurrentTreeReachesTarget(), "after rejection every router still reaches the target");
    CheckRoutesMatchTree(rm, target, "after rejection");

    std::cout << "\n=== Stage 4: static routes ===" << std::endl;
    c.StepOnce(Acts({entry}));
    Check(rm->IsInstalled(), "detour routes installed");
    CheckRoutesMatchTree(rm, target, "single reroute");
    for (const auto& r : rm->DescribeOwnedRoutes())
        if (r.router == entry)
        {
            std::cout << "    router " << r.router << ": " << r.dest << " via " << r.gateway
                      << " if" << r.interface << " (router " << r.neighbor << ")" << std::endl;
        }

    c.StepOnce(Acts({}));
    uint32_t left = 0;
    for (uint32_t r = 0; r < 14; ++r)
        left += rm->CountTargetHostRoutes(r);
    Check(!rm->IsInstalled() && left == 0, "all manager routes removed when rerouting stops",
          std::to_string(left) + " host routes left");
    auto restored = rm->CurrentNextHops();
    Check(restored[entry] == orig, "router 11 back on its original next hop", std::to_string(restored[entry]));
}

// ---------------------------------------------------------------
// Stages 5-7: packet-level A/B (one episode, three phases)
// ---------------------------------------------------------------
inline void PrintPhase(const std::string& name, const PhaseStats& s, uint32_t entry, uint32_t target)
{
    std::cout << std::fixed << std::setprecision(3) << "    " << std::left << std::setw(10) << name
              << " attack sent=" << s.attackSent << " at-target=" << s.attackDeliv
              << " reach=" << s.attackReach()
              << " | legit delivered=" << s.legitFrac() << " delay=" << s.delayMs() << "ms"
              << " qdrops(legit/attack)=" << s.legitQueueDrops << "/" << s.attackQueueDrops
              << " | attack path " << PathStr(DominantPath(s.attackLinks, entry, target))
              << std::defaultfloat << std::endl;
}

inline void Stage5to7(SimController& c)
{
    std::cout << "\n=== Stage 5: packet-level forwarding (attack 11 -> 12, UDP 0.5) ===" << std::endl;
    const uint32_t entry = 11, target = 12;
    c.Reset(AttackCfg(entry, target, 0, 0.5));
    RerouteManager* rm = c.GetRerouteManager();
    const uint32_t orig = rm->GetGlobalNextHop(entry);

    RunPhase(c, Acts({}), 12);   // up to t=1.2 s: attack starts at 1.0 s
    PhaseStats A = RunPhase(c, Acts({}), 30);
    PhaseStats B = RunPhase(c, Acts({entry}), 30);
    const uint32_t alt = rm->CurrentNextHops()[entry];
    PhaseStats C = RunPhase(c, Acts({}), 30);

    PrintPhase("normal", A, entry, target);
    PrintPhase("reroute", B, entry, target);
    PrintPhase("restored", C, entry, target);

    Check(A.A(entry, orig) > 0.95 * A.attackSent, "normal: attack leaves 11 on the original link 11->12",
          std::to_string(A.A(entry, orig)) + " of " + std::to_string(A.attackSent));
    Check(B.A(entry, orig) == 0, "reroute: NO attack packets on the original link 11->12",
          std::to_string(B.A(entry, orig)));
    Check(B.A(entry, alt) > 0.95 * B.attackSent,
          "reroute: attack leaves 11 on the detour link 11->" + std::to_string(alt),
          std::to_string(B.A(entry, alt)) + " of " + std::to_string(B.attackSent));
    auto bp = DominantPath(B.attackLinks, entry, target);
    Check(bp.back() == target && bp.size() > 2, "reroute: packets follow the detour all the way to the target",
          PathStr(bp));
    Check(B.attackDeliv > 0.95 * B.attackSent, "reroute: packets still reach the target",
          std::to_string(B.attackDeliv) + " / " + std::to_string(B.attackSent));
    Check(C.A(entry, orig) > 0.95 * C.attackSent && C.A(entry, alt) == 0,
          "restored: attack back on the original link");

    std::cout << "\n=== Stage 6: mitigation (normal vs reroute) ===" << std::endl;
    std::cout << "    attack reach normal=" << A.attackReach() << " reroute=" << B.attackReach()
              << "  -> rerouting does NOT remove attack traffic; it only moves it" << std::endl;
    Check(std::abs(A.attackReach() - B.attackReach()) < 0.05,
          "reroute alone leaves attack reach unchanged (expected; filtering is actions 1-3)");
    Check(B.legitFrac() > 0.97 * A.legitFrac(), "reroute does not hurt legit delivery under attack",
          std::to_string(A.legitFrac()) + " -> " + std::to_string(B.legitFrac()));

    std::cout << "\n=== Stage 7: legit traffic (flash crowd on 5->12, 155 Mbps) ===" << std::endl;
    EpisodeConfig f;
    f.target = 12;
    f.entry = 7;
    f.attack = 0;
    f.flash = 1;
    f.flashStart = 1.0;
    f.flashDuration = 15.0;
    f.steps = 200;
    f.fastTier = 0;
    c.Reset(f);
    rm = c.GetRerouteManager();
    RunPhase(c, Acts({}), 14);
    PhaseStats FA = RunPhase(c, Acts({}), 40);
    PhaseStats FB = RunPhase(c, Acts({5}), 40);
    const uint32_t alt5 = rm->CurrentNextHops()[5];
    PhaseStats FC = RunPhase(c, Acts({}), 40);
    auto lp = [&](const char* n, const PhaseStats& s) {
        std::cout << std::fixed << std::setprecision(3) << "    " << std::left << std::setw(10) << n
                  << " legit delivered=" << s.legitFrac() << " delay=" << s.delayMs()
                  << "ms legit qdrops=" << s.legitQueueDrops << " | legit-to-target on 5->12="
                  << s.L(5, 12) << " on 5->" << alt5 << "=" << s.L(5, alt5) << std::defaultfloat
                  << std::endl;
    };
    lp("normal", FA);
    lp("reroute@5", FB);
    lp("restored", FC);
    Check(FA.legitQueueDrops > 0, "flash crowd congests 5->12 without reroute",
          std::to_string(FA.legitQueueDrops) + " legit queue drops");
    Check(FB.L(5, 12) == 0 && FB.L(5, alt5) > 0, "reroute@5: legit traffic moved off 5->12 (packet counts)");
    Check(FB.legitFrac() > FA.legitFrac() + 0.02, "reroute@5 improves legit delivery",
          std::to_string(FA.legitFrac()) + " -> " + std::to_string(FB.legitFrac()));
    Check(FB.legitQueueDrops < FA.legitQueueDrops / 4, "reroute@5 removes most legit queue drops",
          std::to_string(FA.legitQueueDrops) + " -> " + std::to_string(FB.legitQueueDrops));
    Check(FC.legitQueueDrops > FB.legitQueueDrops, "restoring routes brings the congestion back (causal check)");
}

// ---------------------------------------------------------------
// Stage 8: scenario matrix
// ---------------------------------------------------------------
inline void Stage8(SimController& c)
{
    std::cout << "\n=== Stage 8: scenarios ===" << std::endl;
    struct P { uint32_t e, t; };
    const std::vector<P> pairs = {{11, 12}, {3, 9}, {0, 12}, {7, 5}, {2, 13}};
    const char* fl[] = {"UDP", "SYN", "ICMP"};
    for (const auto& p : pairs)
        for (int flavor = 0; flavor < 3; ++flavor)
        {
            c.Reset(AttackCfg(p.e, p.t, flavor, 0.3));
            RerouteManager* rm = c.GetRerouteManager();
            const uint32_t orig = rm->GetGlobalNextHop(p.e);
            RunPhase(c, Acts({}), 12);
            PhaseStats A = RunPhase(c, Acts({}), 10);
            PhaseStats B = RunPhase(c, Acts({p.e}), 10);
            const uint32_t alt = rm->CurrentNextHops()[p.e];
            auto pa = DominantPath(A.attackLinks, p.e, p.t);
            auto pb = DominantPath(B.attackLinks, p.e, p.t);
            std::ostringstream d;
            d << "normal " << PathStr(pa) << " | reroute " << PathStr(pb)
              << " | reach " << std::setprecision(3) << B.attackReach();
            Check(A.A(p.e, orig) > 0.95 * A.attackSent && B.A(p.e, orig) == 0 &&
                      B.A(p.e, alt) > 0.95 * B.attackSent && pb.back() == p.t &&
                      B.attackDeliv > 0,
                  std::string(fl[flavor]) + " " + std::to_string(p.e) + "->" + std::to_string(p.t) +
                      ": detour used, original link empty, target reached",
                  d.str());
            // Delivery over the detour is bounded by its narrowest link.
            double bottleneck = 1e300;
            for (size_t i = 0; i + 1 < pb.size(); ++i)
                for (const auto& e : c.GetTopology().edges)
                    if ((e.srcId == pb[i] && e.dstId == pb[i + 1]) ||
                        (e.srcId == pb[i + 1] && e.dstId == pb[i]))
                        bottleneck = std::min(bottleneck, double(DataRate(e.dataRate).GetBitRate()));
            if (B.attackDeliv < 0.9 * B.attackSent)
                std::cout << "    note: only " << std::setprecision(3) << B.attackReach()
                          << " delivered: detour bottleneck " << bottleneck / 1e6
                          << " Mbps is below the flood rate (the reroute congests that link)"
                          << std::endl;
        }

    // Multiple routers: reroute every router on the attack path at once.
    {
        c.Reset(AttackCfg(0, 12, 0, 0.3));
        RerouteManager* rm = c.GetRerouteManager();
        auto path = NextHopPath(rm->CurrentNextHops(), 0, 12);
        std::vector<int> a(14, 0);
        for (uint32_t r : path)
            if (r != 12) a[r] = 4;
        RunPhase(c, Acts({}), 12);
        PhaseStats B = RunPhase(c, a, 10);
        auto nh = rm->CurrentNextHops();
        bool noOrig = true;
        for (uint32_t r : rm->LastAccepted())
            if (B.A(r, rm->GetGlobalNextHop(r)) != 0)
                noOrig = false;
        Check(rm->CurrentTreeReachesTarget() && noOrig && B.attackDeliv > 0.9 * B.attackSent,
              "multiple simultaneous reroutes on path " + PathStr(path),
              "accepted " + std::to_string(rm->LastAccepted().size()) + ", rejected " +
                  std::to_string(rm->LastRejected().size()) + ", attack now " +
                  PathStr(DominantPath(B.attackLinks, 0, 12)));
    }

    // No alternative: requests that would cut the target off.
    {
        c.Reset(AttackCfg(11, 12, 0, 0.3));
        RerouteManager* rm = c.GetRerouteManager();
        RunPhase(c, Acts({}), 12);
        PhaseStats B = RunPhase(c, Acts({5, 11, 13}), 10);
        Check(!rm->LastRejected().empty() && rm->CurrentTreeReachesTarget() &&
                  B.attackDeliv > 0.9 * B.attackSent,
              "no-alternative request set: rejected safely, traffic still delivered",
              "rejected " + std::to_string(rm->LastRejected().size()));
    }

    // Repeated reroute / restore.
    {
        c.Reset(AttackCfg(11, 12, 0, 0.3));
        RerouteManager* rm = c.GetRerouteManager();
        const uint32_t orig = rm->GetGlobalNextHop(11);
        RunPhase(c, Acts({}), 12);
        bool ok = true;
        for (int k = 0; k < 6; ++k)
        {
            PhaseStats on = RunPhase(c, Acts({11}), 4);
            uint32_t routes = 0;
            for (uint32_t r = 0; r < 14; ++r)
                routes += rm->CountTargetHostRoutes(r);
            ok = ok && on.A(11, orig) == 0 && routes == 13 * rm->TargetAddresses().size();
            PhaseStats off = RunPhase(c, Acts({}), 4);
            routes = 0;
            for (uint32_t r = 0; r < 14; ++r)
                routes += rm->CountTargetHostRoutes(r);
            ok = ok && off.A(11, orig) > 0.95 * off.attackSent && routes == 0;
        }
        Check(ok, "6x reroute/restore cycles: correct path each time, no leaked routes",
              "installs=" + std::to_string(rm->InstallCount()));
    }
}

inline int RunAll()
{
    SimController c;
    Stage1(c);
    Stage2to4(c);
    Stage5to7(c);
    Stage8(c);
    std::cout << "\n=== RESULT: " << g_pass << " passed, " << g_fail << " failed ===" << std::endl;
    Simulator::Destroy();
    return g_fail == 0 ? 0 : 1;
}

} // namespace validate
} // namespace ns3

#endif
