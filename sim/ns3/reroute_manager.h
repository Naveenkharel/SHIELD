#ifndef REROUTE_MANAGER_H
#define REROUTE_MANAGER_H

// ===================================================================
// RerouteManager — implements action 4 (REROUTE).
//
// Semantics: a router that chooses REROUTE stops forwarding traffic for
// the attack target over the link it NORMALLY uses (its global-routing
// next hop) and uses a detour instead.  Only traffic destined to the
// target router's addresses is affected.
//
// How it works each step:
//   1. "Primary" next hop of every router = the next hop ns-3 global
//      routing actually uses toward the target (queried once, cached).
//   2. Requests are accepted one by one: block edge (router -> primary)
//      and rebuild a loop-free shortest-path tree toward the target.  A
//      request is rejected if any router would lose its path.
//   3. If at least one request is accepted, a /32 host route toward every
//      target address is installed on every router (static routing has
//      priority 0 > global routing -10, so it overrides).  The tree keeps
//      each router's global next hop wherever that is still a shortest
//      path, so non-requesting routers are disturbed as little as possible.
//   4. If nothing is accepted (or nothing requested), all manager-owned
//      routes are removed and global routing is used again.
//   5. Routes are only reinstalled when the accepted edge set changes.
// ===================================================================

#include "nsfnet-topology.h"
#include "shield_verbose.h"

#include "ns3/ipv4.h"
#include "ns3/ipv4-header.h"
#include "ns3/ipv4-route.h"
#include "ns3/ipv4-list-routing.h"
#include "ns3/ipv4-routing-protocol.h"
#include "ns3/ipv4-static-routing-helper.h"
#include "ns3/ipv4-static-routing.h"
#include "ns3/socket.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <queue>
#include <set>
#include <utility>
#include <vector>

namespace ns3 {

class RerouteManager
{
public:

    static constexpr uint32_t NONE =
        std::numeric_limits<uint32_t>::max();

    // Must be constructed AFTER Ipv4GlobalRoutingHelper::PopulateRoutingTables().
    RerouteManager(const Topology& topology, uint32_t targetRouterId)
        : m_topology(topology),
          m_target(targetRouterId)
    {
        const uint32_t n = m_topology.nodes.GetN();

        m_ownedRouteIndices.resize(n);
        m_globalNextHop.assign(n, NONE);

        if (m_target >= n)
            return;

        m_targetAddresses = GetTargetAddresses(m_target);

        Ptr<Ipv4> targetIpv4 =
            m_topology.nodes.Get(m_target)->GetObject<Ipv4>();

        // Attack / benign traffic to the target uses interface 1 address.
        Ipv4Address probeDst =
            targetIpv4->GetAddress(1, 0).GetLocal();

        for (uint32_t r = 0; r < n; ++r)
        {
            if (r != m_target)
                m_globalNextHop[r] = QueryGlobalNextHop(r, probeDst);
        }

        // Sanity: global next hops should form a valid tree.  If they do
        // not (should not happen), fall back to pure BFS tie-breaking.
        RoutingTree normal = BuildRoutingTree({});

        for (uint32_t r = 0; r < n; ++r)
        {
            if (r == m_target)
                continue;

            if (m_globalNextHop[r] != normal.nextHop[r])
            {
                ShieldOut()
                    << "[Reroute] Router " << r
                    << ": global next hop " << m_globalNextHop[r]
                    << " not on a BFS shortest path; using "
                    << normal.nextHop[r] << std::endl;

                m_globalNextHop[r] = normal.nextHop[r];
            }
        }
    }

    ~RerouteManager()
    {
        // Topology is destroyed by Simulator::Destroy() in Reset(); do not
        // touch routing objects here.
    }

    // Action 4 = REROUTE.
    void ApplyActions(const std::vector<int>& actions)
    {
        const uint32_t n = m_topology.nodes.GetN();

        if (m_target >= n || m_targetAddresses.empty())
            return;

        // -------------------------------------------------
        // 1. Collect reroute requests.
        // -------------------------------------------------

        std::vector<uint32_t> requested;

        for (uint32_t r = 0; r < actions.size() && r < n; ++r)
        {
            if (r != m_target && actions[r] == 4)
                requested.push_back(r);
        }

        // -------------------------------------------------
        // 2. Incrementally accept safe requests.
        // -------------------------------------------------

        EdgeSet accepted;
        RoutingTree tree = BuildRoutingTree(accepted);
        uint32_t acceptedCount = 0;
        uint32_t rejectedCount = 0;

        m_lastRequested = requested;
        m_lastAccepted.clear();
        m_lastRejected.clear();

        for (uint32_t r : requested)
        {
            const uint32_t primary = m_globalNextHop[r];

            if (primary == NONE)
            {
                rejectedCount++;
                m_lastRejected.push_back(r);
                continue;
            }

            EdgeSet trial = accepted;
            trial.insert({r, primary});

            RoutingTree trialTree = BuildRoutingTree(trial);

            if (IsCompleteTree(trialTree, trial))
            {
                accepted = trial;
                tree = trialTree;
                acceptedCount++;
                m_lastAccepted.push_back(r);

                ShieldOut()
                    << "[Reroute] Router " << r << ": accepted "
                    << primary << " -> " << trialTree.nextHop[r]
                    << std::endl;
            }
            else
            {
                rejectedCount++;
                m_lastRejected.push_back(r);

                ShieldOut()
                    << "[Reroute] Router " << r
                    << ": rejected; would disconnect a router from target "
                    << m_target << std::endl;
            }
        }

        // -------------------------------------------------
        // 3. Nothing accepted -> plain global routing.
        // -------------------------------------------------

        m_currentTree = acceptedCount ? tree : BuildRoutingTree({});

        if (acceptedCount == 0)
        {
            if (m_installed)
            {
                ClearRoutes();
                m_installed = false;
                m_installedEdges.clear();

                ShieldOut()
                    << "[Reroute] No active reroutes. Restored global routes."
                    << std::endl;
            }
            return;
        }

        // Same detour as last step: routes already installed.
        if (m_installed && accepted == m_installedEdges)
            return;

        // -------------------------------------------------
        // 4. Validate every route before touching tables.
        // -------------------------------------------------

        struct RoutePlan
        {
            uint32_t router;
            Ipv4Address gateway;
            uint32_t interfaceIndex;
            Ptr<Ipv4StaticRouting> routing;
        };

        std::vector<RoutePlan> plans;

        for (uint32_t r = 0; r < n; ++r)
        {
            if (r == m_target)
                continue;

            const NeighborLinkInfo* link = FindNeighbor(r, tree.nextHop[r]);
            Ptr<Ipv4StaticRouting> routing = GetStaticRouting(r);
            Ptr<Ipv4> ipv4 = m_topology.nodes.Get(r)->GetObject<Ipv4>();

            if (!link || !routing || !ipv4 ||
                link->interfaceIndex >= ipv4->GetNInterfaces() ||
                link->gatewayAddress == Ipv4Address::GetZero())
            {
                std::cerr << "[Reroute] Invalid route plan on router " << r
                          << ". Previous routes preserved." << std::endl;
                return;
            }

            plans.push_back({r, link->gatewayAddress,
                             link->interfaceIndex, routing});
        }

        // -------------------------------------------------
        // 5. Commit.
        // -------------------------------------------------

        ClearRoutes();

        for (const auto& plan : plans)
        {
            for (Ipv4Address dst : m_targetAddresses)
            {
                plan.routing->AddHostRouteTo(dst, plan.gateway,
                                             plan.interfaceIndex);

                m_ownedRouteIndices[plan.router].push_back(
                    plan.routing->GetNRoutes() - 1);
            }
        }

        m_installed = true;
        m_installedEdges = accepted;
        m_installCount++;

        ShieldOut()
            << "[Reroute] Installed detour tree toward target " << m_target
            << " | accepted=" << acceptedCount
            << " rejected=" << rejectedCount << std::endl;
    }

    // Remove only static routes owned by this manager.
    void ClearRoutes()
    {
        for (uint32_t r = 0; r < m_ownedRouteIndices.size(); ++r)
        {
            auto& indices = m_ownedRouteIndices[r];

            if (indices.empty())
                continue;

            Ptr<Ipv4StaticRouting> routing = GetStaticRouting(r);

            if (routing)
            {
                // Remove highest index first so lower indices stay valid.
                std::sort(indices.begin(), indices.end(),
                          std::greater<uint32_t>());

                for (uint32_t index : indices)
                {
                    if (index < routing->GetNRoutes())
                        routing->RemoveRoute(index);
                }
            }

            indices.clear();
        }
    }

    uint32_t GetGlobalNextHop(uint32_t r) const
    {
        return r < m_globalNextHop.size() ? m_globalNextHop[r] : NONE;
    }

    // ---------------- routing context for observations ----------------

    // Bottleneck capacity (bit/s) of r's path to the target if its normal
    // next-hop link were blocked; 0 if no such path.
    double DetourBottleneck(uint32_t r) const
    {
        if (r >= m_globalNextHop.size() || r == m_target || m_globalNextHop[r] == NONE)
            return 0.0;
        EdgeSet blocked;
        blocked.insert({r, m_globalNextHop[r]});
        RoutingTree t = BuildRoutingTree(blocked);
        if (t.distance[r] == NONE)
            return 0.0;
        double w = 1e300;
        uint32_t cur = r, hops = 0;
        while (cur != m_target && hops++ <= m_globalNextHop.size())
        {
            const uint32_t nx = t.nextHop[cur];
            if (nx == NONE)
                return 0.0;
            w = std::min(w, LinkRate(cur, nx));
            cur = nx;
        }
        return cur == m_target ? w : 0.0;
    }

    // Capacity of the link a-b in bit/s (0 if not adjacent).
    double LinkRate(uint32_t a, uint32_t b) const
    {
        for (const auto& e : m_topology.edges)
            if ((e.srcId == a && e.dstId == b) || (e.srcId == b && e.dstId == a))
                return static_cast<double>(DataRate(e.dataRate).GetBitRate());
        return 0.0;
    }

    double NormalLinkRate(uint32_t r) const
    {
        if (r >= m_globalNextHop.size() || m_globalNextHop[r] == NONE)
            return 0.0;
        return LinkRate(r, m_globalNextHop[r]);
    }

    int HopsToTarget(uint32_t r) const
    {
        RoutingTree t = BuildRoutingTree({});
        return (r < t.distance.size() && t.distance[r] != NONE) ? static_cast<int>(t.distance[r]) : 0;
    }

    // ---------------- introspection (validation / info) ----------------

    const std::vector<uint32_t>& LastRequested() const { return m_lastRequested; }
    const std::vector<uint32_t>& LastAccepted() const { return m_lastAccepted; }
    const std::vector<uint32_t>& LastRejected() const { return m_lastRejected; }
    bool IsInstalled() const { return m_installed; }
    uint32_t InstallCount() const { return m_installCount; }
    const std::vector<Ipv4Address>& TargetAddresses() const { return m_targetAddresses; }

    // Next hop of every router in the tree currently in force (global
    // next hops when no detour is installed).
    std::vector<uint32_t> CurrentNextHops() const
    {
        if (m_currentTree.nextHop.empty())
            return m_globalNextHop;
        return m_currentTree.nextHop;
    }

    // Does every non-target router reach the target over the current tree
    // (walking next hops, no loops)?
    bool CurrentTreeReachesTarget() const
    {
        const auto nh = CurrentNextHops();
        const uint32_t n = nh.size();
        for (uint32_t r = 0; r < n; ++r)
        {
            uint32_t cur = r, hops = 0;
            while (cur != m_target)
            {
                if (cur >= n || nh[cur] == NONE || ++hops > n)
                    return false;
                cur = nh[cur];
            }
        }
        return true;
    }

    struct OwnedRoute
    {
        uint32_t router;
        Ipv4Address dest;
        Ipv4Address gateway;
        uint32_t interface;
        int neighbor;      // router id behind the gateway, -1 unknown
    };

    // Reads the manager-owned routes back out of the routing tables.
    std::vector<OwnedRoute> DescribeOwnedRoutes() const
    {
        std::vector<OwnedRoute> out;
        for (uint32_t r = 0; r < m_ownedRouteIndices.size(); ++r)
        {
            Ptr<Ipv4StaticRouting> routing = GetStaticRouting(r);
            if (!routing)
                continue;
            for (uint32_t idx : m_ownedRouteIndices[r])
            {
                if (idx >= routing->GetNRoutes())
                    continue;
                Ipv4RoutingTableEntry e = routing->GetRoute(idx);
                int nb = -1;
                auto it = m_topology.neighborMap.find(r);
                if (it != m_topology.neighborMap.end())
                    for (const auto& l : it->second)
                        if (l.gatewayAddress == e.GetGateway())
                            nb = static_cast<int>(l.neighborId);
                out.push_back({r, e.GetDest(), e.GetGateway(), e.GetInterface(), nb});
            }
        }
        return out;
    }

    // Number of static host routes toward target addresses on a router,
    // whoever installed them (used to prove ClearRoutes removed them).
    uint32_t CountTargetHostRoutes(uint32_t router) const
    {
        Ptr<Ipv4StaticRouting> routing = GetStaticRouting(router);
        if (!routing)
            return 0;
        uint32_t c = 0;
        for (uint32_t i = 0; i < routing->GetNRoutes(); ++i)
        {
            Ipv4RoutingTableEntry e = routing->GetRoute(i);
            if (e.IsHost() &&
                std::find(m_targetAddresses.begin(), m_targetAddresses.end(),
                          e.GetDest()) != m_targetAddresses.end())
                c++;
        }
        return c;
    }

private:

    using Edge = std::pair<uint32_t, uint32_t>;   // (from, to)
    using EdgeSet = std::set<Edge>;

    struct RoutingTree
    {
        std::vector<uint32_t> distance;
        std::vector<uint32_t> nextHop;
    };

    const Topology& m_topology;
    uint32_t m_target;

    std::vector<Ipv4Address> m_targetAddresses;
    std::vector<uint32_t> m_globalNextHop;
    std::vector<std::vector<uint32_t>> m_ownedRouteIndices;

    bool m_installed = false;
    EdgeSet m_installedEdges;
    uint32_t m_installCount = 0;
    RoutingTree m_currentTree;
    std::vector<uint32_t> m_lastRequested, m_lastAccepted, m_lastRejected;

    // -----------------------------------------------------

    Ptr<Ipv4StaticRouting> GetStaticRouting(uint32_t node) const
    {
        if (node >= m_topology.nodes.GetN())
            return nullptr;

        Ptr<Ipv4> ipv4 = m_topology.nodes.Get(node)->GetObject<Ipv4>();

        if (!ipv4)
            return nullptr;

        Ipv4StaticRoutingHelper helper;
        return helper.GetStaticRouting(ipv4);
    }

    // The non-static protocol inside the node's Ipv4ListRouting, i.e.
    // ns-3 global routing.  Queried through the Ipv4RoutingProtocol base
    // class so this works whether or not global routing is templated
    // (it is in ns-3.45+).
    Ptr<Ipv4RoutingProtocol> GetGlobalRouting(uint32_t node) const
    {
        Ptr<Ipv4> ipv4 = m_topology.nodes.Get(node)->GetObject<Ipv4>();

        if (!ipv4)
            return nullptr;

        Ptr<Ipv4RoutingProtocol> proto = ipv4->GetRoutingProtocol();
        Ptr<Ipv4ListRouting> list = DynamicCast<Ipv4ListRouting>(proto);

        if (!list)
            return DynamicCast<Ipv4StaticRouting>(proto) ? nullptr : proto;

        for (uint32_t i = 0; i < list->GetNRoutingProtocols(); ++i)
        {
            int16_t priority = 0;
            Ptr<Ipv4RoutingProtocol> p =
                list->GetRoutingProtocol(i, priority);

            if (p && !DynamicCast<Ipv4StaticRouting>(p))
                return p;
        }

        return nullptr;
    }

    // Next hop (router ID) that ns-3 global routing uses from `router`
    // toward `dst`, or NONE.
    uint32_t QueryGlobalNextHop(uint32_t router, Ipv4Address dst) const
    {
        Ptr<Ipv4RoutingProtocol> global = GetGlobalRouting(router);

        if (!global)
            return NONE;

        Ipv4Header header;
        header.SetDestination(dst);

        Socket::SocketErrno err;
        Ptr<Ipv4Route> route =
            global->RouteOutput(nullptr, header, nullptr, err);

        if (!route)
            return NONE;

        auto it = m_topology.neighborMap.find(router);

        if (it == m_topology.neighborMap.end())
            return NONE;

        for (const auto& link : it->second)
        {
            if (route->GetGateway() == link.gatewayAddress ||
                route->GetOutputDevice() == link.localDevice)
            {
                return link.neighborId;
            }
        }

        return NONE;
    }

    const NeighborLinkInfo* FindNeighbor(uint32_t router,
                                         uint32_t neighbor) const
    {
        auto it = m_topology.neighborMap.find(router);

        if (it == m_topology.neighborMap.end())
            return nullptr;

        for (const auto& link : it->second)
        {
            if (link.neighborId == neighbor)
                return &link;
        }

        return nullptr;
    }

    std::vector<Ipv4Address> GetTargetAddresses(uint32_t target) const
    {
        std::vector<Ipv4Address> addresses;

        Ptr<Ipv4> ipv4 = m_topology.nodes.Get(target)->GetObject<Ipv4>();

        if (!ipv4)
            return addresses;

        // Interface 0 is loopback.
        for (uint32_t i = 1; i < ipv4->GetNInterfaces(); ++i)
        {
            for (uint32_t a = 0; a < ipv4->GetNAddresses(i); ++a)
            {
                Ipv4Address addr = ipv4->GetAddress(i, a).GetLocal();

                if (addr != Ipv4Address::GetZero())
                    addresses.push_back(addr);
            }
        }

        return addresses;
    }

    // Every non-target router has a next hop that is a real, unblocked
    // neighbor exactly one hop closer to the target (=> loop-free).
    bool IsCompleteTree(const RoutingTree& tree,
                        const EdgeSet& blocked) const
    {
        const uint32_t n = m_topology.nodes.GetN();

        for (uint32_t r = 0; r < n; ++r)
        {
            if (r == m_target)
                continue;

            const uint32_t next = tree.nextHop[r];

            if (tree.distance[r] == NONE || next >= n)
                return false;

            if (tree.distance[next] + 1 != tree.distance[r])
                return false;

            if (blocked.count({r, next}) > 0)
                return false;

            if (!FindNeighbor(r, next))
                return false;
        }

        return true;
    }

    // Shortest-path tree toward m_target that never uses a blocked
    // directed edge.  Among equal-length options, the router's global
    // next hop is preferred, then the lowest neighbor ID.
    RoutingTree BuildRoutingTree(const EdgeSet& blocked) const
    {
        const uint32_t n = m_topology.nodes.GetN();

        RoutingTree tree;
        tree.distance.assign(n, NONE);
        tree.nextHop.assign(n, NONE);

        if (m_target >= n)
            return tree;

        // Reverse BFS from target: distance[r] = hops r -> target using
        // only allowed edges r -> x.
        std::queue<uint32_t> q;
        tree.distance[m_target] = 0;
        q.push(m_target);

        while (!q.empty())
        {
            const uint32_t cur = q.front();
            q.pop();

            auto it = m_topology.neighborMap.find(cur);

            if (it == m_topology.neighborMap.end())
                continue;

            for (const auto& link : it->second)
            {
                const uint32_t pred = link.neighborId;

                if (pred >= n || blocked.count({pred, cur}) > 0)
                    continue;

                if (tree.distance[pred] != NONE)
                    continue;

                tree.distance[pred] = tree.distance[cur] + 1;
                q.push(pred);
            }
        }

        // Pick next hops in order of increasing distance, so each router's
        // choice can use the bottleneck width already known downstream.
        //   1. keep the global (normal) next hop if it is still a valid
        //      shortest-path hop -> routers that did not ask to reroute
        //      keep their path wherever possible;
        //   2. otherwise take the WIDEST shortest-path hop (largest
        //      bottleneck capacity to the target), ties -> lowest id.
        //      Lowest-id alone sent detours over 100 Mbps links.
        std::vector<uint32_t> order;
        for (uint32_t r = 0; r < n; ++r)
            if (tree.distance[r] != NONE)
                order.push_back(r);
        std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            return tree.distance[a] < tree.distance[b];
        });

        std::vector<double> width(n, 0.0);
        width[m_target] = 1e300;

        for (uint32_t r : order)
        {
            if (r == m_target)
                continue;

            auto ok = [&](uint32_t x) {
                return x < n &&
                       tree.distance[x] != NONE &&
                       tree.distance[x] + 1 == tree.distance[r] &&
                       blocked.count({r, x}) == 0 &&
                       FindNeighbor(r, x) != nullptr;
            };

            const uint32_t preferred =
                r < m_globalNextHop.size() ? m_globalNextHop[r] : NONE;

            uint32_t best = NONE;
            double bestWidth = -1.0;

            if (preferred != NONE && ok(preferred))
            {
                best = preferred;
                bestWidth = std::min(LinkRate(r, preferred), width[preferred]);
            }
            else
            {
                for (const auto& link : m_topology.neighborMap.at(r))
                {
                    const uint32_t x = link.neighborId;
                    if (!ok(x))
                        continue;
                    const double w = std::min(LinkRate(r, x), width[x]);
                    if (w > bestWidth || (w == bestWidth && x < best))
                    {
                        best = x;
                        bestWidth = w;
                    }
                }
            }

            width[r] = std::max(0.0, bestWidth);
            tree.nextHop[r] = best;
        }

        return tree;
    }
};

} // namespace ns3

#endif
