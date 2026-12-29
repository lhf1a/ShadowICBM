package dev.shadowicbm;

import com.google.gson.JsonArray;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Unified tunnel target models and shoes config builders for single nodes, multi-hop proxy chains,
 * and Hiddify-style balancers (lowest delay, failover, native round-robin).
 */
final class TunnelTarget {
    static final String CHAIN_PREFIX = "chain:";
    static final String BALANCER_PREFIX = "balancer:";

    static final String STRATEGY_LOWEST_DELAY = "lowest_delay";
    static final String STRATEGY_FAILOVER = "failover";
    static final String STRATEGY_ROUND_ROBIN = "round_robin";

    static final String SCOPE_ALL = "all";
    static final String SCOPE_LOCAL = "local";
    static final String SCOPE_SUB_PREFIX = "sub:";
    static final String SCOPE_CUSTOM = "custom";

    private static final Set<String> HOP0_ONLY_PROTOCOLS =
            Set.of("WireGuard", "Hysteria", "Hysteria2", "TUIC", "Juicity", "HTTP3", "MASQUE");

    private TunnelTarget() {}

    static boolean isChainKey(String key) {
        return key != null && key.startsWith(CHAIN_PREFIX) && key.length() > CHAIN_PREFIX.length();
    }

    static boolean isBalancerKey(String key) {
        return key != null
                && key.startsWith(BALANCER_PREFIX)
                && key.length() > BALANCER_PREFIX.length();
    }

    static String normalizeStrategy(String raw) {
        if (STRATEGY_FAILOVER.equals(raw) || STRATEGY_ROUND_ROBIN.equals(raw)) return raw;
        return STRATEGY_LOWEST_DELAY;
    }

    static final class ProxyChain {
        final String id;
        final String name;
        final List<String> hopKeys;

        ProxyChain(String id, String name, List<String> hopKeys) {
            this.id = id;
            this.name = name == null ? "" : name.trim();
            this.hopKeys =
                    hopKeys == null
                            ? Collections.emptyList()
                            : Collections.unmodifiableList(new ArrayList<>(hopKeys));
        }

        String key() {
            return CHAIN_PREFIX + id;
        }

        static void validateHops(List<ProxyNode> hops) {
            if (hops == null || hops.size() < 2) {
                throw new IllegalArgumentException(
                        NodeLinks.tr(
                                "A proxy chain requires at least 2 nodes",
                                "代理链至少需要选择 2 个节点"));
            }
            if (hops.size() > 5) {
                throw new IllegalArgumentException(
                        NodeLinks.tr(
                                "A proxy chain supports up to 5 hops",
                                "代理链最多支持 5 跳节点"));
            }
            for (int i = 1; i < hops.size(); i++) {
                ProxyNode hop = hops.get(i);
                if (HOP0_ONLY_PROTOCOLS.contains(hop.protocol)) {
                    throw new IllegalArgumentException(
                            NodeLinks.tr(
                                    hop.protocol + " can only be used as the entry hop (hop 1)",
                                    hop.protocol + " 仅可作为入口节点（第 1 跳）"));
                }
            }
        }

        static String buildConfig(List<ProxyNode> hops) {
            validateHops(hops);
            JsonArray singleChain = new JsonArray();
            for (ProxyNode hop : hops) {
                singleChain.add(hop.outboundCopy());
            }
            JsonArray chains = new JsonArray();
            chains.add(singleChain);
            return ProxyNode.buildGroupConfig(chains, null);
        }

        String summary(List<ProxyNode> hops) {
            if (hops == null || hops.isEmpty()) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < hops.size(); i++) {
                if (i > 0) sb.append(" → ");
                sb.append(hops.get(i).name);
            }
            return sb.toString();
        }
    }

    static final class Balancer {
        final String id;
        final String name;
        final String strategy;
        final String scope;
        final List<String> memberKeys;
        final int intervalSec;

        Balancer(
                String id,
                String name,
                String strategy,
                String scope,
                List<String> memberKeys,
                int intervalSec) {
            this.id = id;
            this.name = name == null ? "" : name.trim();
            this.strategy = normalizeStrategy(strategy);
            this.scope = scope == null || scope.trim().isEmpty() ? SCOPE_ALL : scope.trim();
            this.memberKeys =
                    memberKeys == null
                            ? Collections.emptyList()
                            : Collections.unmodifiableList(new ArrayList<>(memberKeys));
            this.intervalSec = Math.max(0, intervalSec);
        }

        String key() {
            return BALANCER_PREFIX + id;
        }

        static String buildRoundRobinConfig(List<ProxyNode> members) {
            if (members == null || members.isEmpty()) {
                throw new IllegalArgumentException(
                        NodeLinks.tr(
                                "Balancer has no available member nodes",
                                "负载均衡器没有可用成员节点"));
            }
            JsonArray chains = new JsonArray();
            for (ProxyNode member : members) {
                JsonArray single = new JsonArray();
                single.add(member.outboundCopy());
                chains.add(single);
            }
            return ProxyNode.buildGroupConfig(chains, members.size() > 1 ? "round-robin" : null);
        }
    }

    enum Kind { NODE, CHAIN, BALANCER }

    static final class ResolvedTarget {
        final Kind kind;
        final String key;
        final String title;
        final ProxyNode node;
        final ProxyChain chain;
        final List<ProxyNode> hops;
        final Balancer balancer;
        final List<ProxyNode> members;

        private ResolvedTarget(
                Kind kind,
                String key,
                String title,
                ProxyNode node,
                ProxyChain chain,
                List<ProxyNode> hops,
                Balancer balancer,
                List<ProxyNode> members) {
            this.kind = kind;
            this.key = key;
            this.title = title;
            this.node = node;
            this.chain = chain;
            this.hops = hops == null ? Collections.emptyList() : hops;
            this.balancer = balancer;
            this.members = members == null ? Collections.emptyList() : members;
        }

        static ResolvedTarget ofNode(ProxyNode node) {
            String title = node.name.equals(node.address) ? node.endpoint() : node.name;
            return new ResolvedTarget(Kind.NODE, node.key, title, node, null, null, null, null);
        }

        static ResolvedTarget ofChain(ProxyChain chain, List<ProxyNode> hops) {
            String title = chain.name.isEmpty() ? chain.summary(hops) : chain.name;
            return new ResolvedTarget(Kind.CHAIN, chain.key(), title, null, chain, hops, null, null);
        }

        static ResolvedTarget ofBalancer(Balancer balancer, List<ProxyNode> members) {
            return new ResolvedTarget(
                    Kind.BALANCER,
                    balancer.key(),
                    balancer.name,
                    null,
                    null,
                    null,
                    balancer,
                    members);
        }

        boolean usesNodeKey(String nodeKey) {
            if (nodeKey == null) return false;
            if (kind == Kind.NODE) return nodeKey.equals(key);
            if (kind == Kind.CHAIN) return chain != null && chain.hopKeys.contains(nodeKey);
            if (kind == Kind.BALANCER) {
                for (ProxyNode m : members) {
                    if (nodeKey.equals(m.key)) return true;
                }
            }
            return false;
        }
    }
}
