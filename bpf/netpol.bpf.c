// SPDX-License-Identifier: MIT
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif
#ifndef IPPROTO_UDP
#define IPPROTO_UDP 17
#endif
#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif

#define ACTION_DENY  0
#define ACTION_ALLOW 1

#define CGROUP_BITS 64
#define PROTO_BITS  8
#define DPORT_BITS  16
#define IPV4_BITS   32
#define MAX_PREFIX_BITS (CGROUP_BITS + PROTO_BITS + DPORT_BITS + IPV4_BITS)

struct rule_key {
    __u32 prefixlen;
    __u8 data[15];
};

struct rule_value {
    __u8 action;
    __u8 pad[7];
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct rule_key);
    __type(value, struct rule_value);
} policy_rules SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} default_actions SEC(".maps");

static __always_inline void encode_cgroup(__u8 *data, __u64 cgroup_id)
{
#pragma unroll
    for (int i = 0; i < 8; i++) {
        data[i] = (__u8)(cgroup_id >> (56 - i * 8));
    }
}

static __always_inline void build_key(struct rule_key *key, __u64 cgroup_id, __u8 proto, __u16 dport_net, __be32 dst_ip)
{
    __u16 dport = bpf_ntohs(dport_net);
    __u32 dst = bpf_ntohl(dst_ip);

    __builtin_memset(key, 0, sizeof(*key));
    key->prefixlen = MAX_PREFIX_BITS;

    encode_cgroup(key->data, cgroup_id);
    key->data[8] = proto;
    key->data[9] = (__u8)(dport >> 8);
    key->data[10] = (__u8)dport;
    key->data[11] = (__u8)(dst >> 24);
    key->data[12] = (__u8)(dst >> 16);
    key->data[13] = (__u8)(dst >> 8);
    key->data[14] = (__u8)dst;
}

static __always_inline struct rule_value *lookup_rule(__u64 cgroup_id, __u8 proto, __u16 dport, __be32 dst_ip)
{
    struct rule_key key;
    struct rule_value *rule;

    build_key(&key, cgroup_id, proto, dport, dst_ip);
    rule = bpf_map_lookup_elem(&policy_rules, &key);
    if (rule) {
        return rule;
    }

    if (dport != 0) {
        build_key(&key, cgroup_id, proto, 0, dst_ip);
        rule = bpf_map_lookup_elem(&policy_rules, &key);
        if (rule) {
            return rule;
        }
    }

    if (proto != 0) {
        build_key(&key, cgroup_id, 0, 0, dst_ip);
        rule = bpf_map_lookup_elem(&policy_rules, &key);
        if (rule) {
            return rule;
        }
    }

    return 0;
}

static __always_inline int apply_rule(struct rule_value *rule, __u32 bytes)
{
    __sync_fetch_and_add(&rule->packets, 1);
    __sync_fetch_and_add(&rule->bytes, bytes);
    return rule->action == ACTION_ALLOW ? 1 : 0;
}

static __always_inline int apply_default(__u64 cgroup_id)
{
    __u8 *action = bpf_map_lookup_elem(&default_actions, &cgroup_id);

    if (!action) {
        // Fail-open for unmanaged cgroups. Change to 0 for stricter lab behavior.
        return 1;
    }

    return *action == ACTION_ALLOW ? 1 : 0;
}

SEC("cgroup_skb/egress")
int enforce_egress(struct __sk_buff *skb)
{
    struct iphdr iph;
    __u64 cgroup_id;
    __u16 dport = 0;
    __u32 ip_header_len;
    struct rule_value *rule;

    if (bpf_skb_load_bytes(skb, 0, &iph, sizeof(iph)) < 0) {
        return 1;
    }

    if (iph.version != 4) {
        return 1;
    }

    ip_header_len = iph.ihl * 4;
    if (ip_header_len < sizeof(iph)) {
        return 1;
    }

    if (iph.protocol == IPPROTO_TCP || iph.protocol == IPPROTO_UDP) {
        // TCP/UDP destination port is two bytes after source port.
        if (bpf_skb_load_bytes(skb, ip_header_len + 2, &dport, sizeof(dport)) < 0) {
            return 1;
        }
    }

    cgroup_id = bpf_get_current_cgroup_id();
    rule = lookup_rule(cgroup_id, iph.protocol, dport, iph.daddr);
    if (rule) {
        return apply_rule(rule, skb->len);
    }

    return apply_default(cgroup_id);
}

char LICENSE[] SEC("license") = "MIT";
