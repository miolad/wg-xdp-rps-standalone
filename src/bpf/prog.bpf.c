#include "vmlinux-wg.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define CHACHA20_IMPLEMENTATION
#include "chacha20.h"
#include "jhash.h"

// Enough for an inner IPv4 header and the two transport ports
#define MIN_INNER_PACKET_SIZE (sizeof(struct iphdr) + sizeof(u16)*2)

struct hash_key {
    __le32 key_idx;
    u16 incoming_port;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct hash_key);
    __type(value, ChaCha20_Ctx);
    __uint(max_entries, 128);
} crypto_ctxs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __type(key, struct hash_key);
    __type(value, ChaCha20_Ctx);
    __uint(max_entries, 128);
} crypto_ctxs_percpu SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_CPUMAP);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(struct bpf_cpumap_val));
    __uint(max_entries, 1); /* Will be overridden by user-space */
} cpu_map SEC(".maps");

#ifdef EXTRACT_TX_KEYS
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct hash_key);
    __type(value, key256_t);
    __uint(max_entries, 128);
} tx_keys SEC(".maps");
#endif

u32 num_possible_cpus;

SEC("fentry/wg_index_hashtable_replace")
int BPF_PROG(intercept_wg_session_keys, struct index_hashtable *table,
        struct index_hashtable_entry *old, struct index_hashtable_entry *new)
{
    struct noise_keypair *new_keypair = container_of(new,
                                                struct noise_keypair, entry);
    struct hash_key hk = {0};
    key256_t rcv_key;
    nonce96_t nonce = {0};
    ChaCha20_Ctx cctx;
    long ret;

#ifdef EXTRACT_TX_KEYS
    key256_t send_key;
#endif

    BPF_CORE_READ_INTO(&hk.key_idx, old, index);
    BPF_CORE_READ_INTO(&hk.incoming_port, new, peer, device, incoming_port);
    BPF_CORE_READ_INTO(&rcv_key, new_keypair, receiving.key);
    ChaCha20_init(&cctx, rcv_key, nonce, 1);
    cctx.state[12] = 1;

    ret = bpf_map_update_elem(&crypto_ctxs, &hk, &cctx, BPF_ANY);
    if (ret < 0)
        bpf_printk("intercept_wg_session_keys: failed to update crypto_ctxs map: %ld", ret);
    else
        bpf_printk("intercept_wg_session_keys: updated crypto_ctxs map with key_idx %u, incoming_port %u",
                hk.key_idx, hk.incoming_port);

    ret = bpf_map_delete_elem(&crypto_ctxs_percpu, &hk);
    if (ret < 0)
        bpf_printk("intercept_wg_session_keys: failed to delete from crypto_ctxs_percpu map: %ld", ret);

#ifdef EXTRACT_TX_KEYS
    BPF_CORE_READ_INTO(&hk.key_idx, new_keypair, remote_index);
    BPF_CORE_READ_INTO(&send_key, new_keypair, sending.key);

    ret = bpf_map_update_elem(&tx_keys, &hk, &send_key, BPF_ANY);
    if (ret < 0)
        bpf_printk("intercept_wg_session_keys: failed to update tx_keys map: %ld", ret);
    else
        bpf_printk("intercept_wg_session_keys: updated tx_keys map with key_idx %u", hk.key_idx);
#endif

    return 0;
}

struct inner_tuple {
    __be32 saddr;
    __be32 daddr;
    union {
        u32 ports;
        struct {
            __be16 sport;
            __be16 dport;
        };
    };
    u8 protocol;
    u8 ver_ihl;
};

/*
 * Decrypt the first bytes of the inner packet (assumed IPv4 without options)
 * by XORing them with the first ChaCha20 keystream block of this message.
 * Returns 0 on success, -1 if no crypto context is known for this session.
 */
static __always_inline int wg_decrypt_inner_tuple(const struct hash_key *hk,
        const __le64 *counter, const struct iphdr *inner_iph,
        struct inner_tuple *t)
{
    ChaCha20_Ctx *cctx;
    u32 chacha_block[16];
    struct iphdr *inner_keystream_iph = (struct iphdr *)chacha_block;
    long ret;

    cctx = bpf_map_lookup_elem(&crypto_ctxs_percpu, hk);
    if (!cctx) {
        cctx = bpf_map_lookup_elem(&crypto_ctxs, hk);
        if (!cctx)
            return -1;

        ret = bpf_map_update_elem(&crypto_ctxs_percpu, hk, cctx, BPF_ANY);
        if (ret < 0) {
            bpf_printk("wg_decrypt_inner_tuple: failed to update crypto_ctxs_percpu map: %ld", ret);
            return -1;
        }
    }

    __builtin_memcpy(&cctx->state[14], counter, sizeof(*counter));
    ChaCha20_block_next(cctx->state, chacha_block);

    t->saddr    = inner_iph->saddr    ^ inner_keystream_iph->saddr;
    t->daddr    = inner_iph->daddr    ^ inner_keystream_iph->daddr;
    t->protocol = inner_iph->protocol ^ inner_keystream_iph->protocol;
    t->ver_ihl  = *(u8 *)inner_iph    ^ *(u8 *)inner_keystream_iph;
    t->ports    = *((u32 *)(inner_iph + 1)) ^
                                    *((u32 *)(inner_keystream_iph + 1));

    return 0;
}

SEC("xdp")
int wg_xdp_steering(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr       *eth = data;
    struct iphdr        *iph = data + sizeof(*eth);
    struct udphdr       *uh  = data + sizeof(*eth) + sizeof(*iph);
    struct message_data *wgh = data + sizeof(*eth) + sizeof(*iph) + sizeof(*uh);
    u32 hash = 0;
    struct hash_key hk = {0};
    struct inner_tuple t;

    if (data + sizeof(*eth) + sizeof(*iph) + sizeof(*uh) + sizeof(*wgh) +
                                            MIN_INNER_PACKET_SIZE > data_end)
        goto out;
    if (bpf_ntohs(eth->h_proto) != 0x0800 /* IPv4 */)
        goto out;
    if (iph->protocol != 17 /* UDP */)
        goto out;
    if (wgh->header.type != MESSAGE_DATA)
        goto out;

    hk.key_idx = wgh->key_idx;
    hk.incoming_port = bpf_ntohs(uh->dest);

    if (wg_decrypt_inner_tuple(&hk, &wgh->counter,
                    (struct iphdr *)wgh->encrypted_data, &t) < 0)
        goto out;

    // Hash the inner five-tuple
    hash = hash_ntuple(t.saddr, t.daddr, t.protocol, t.ports, hk.key_idx);

    // bpf_printk("wg_xdp_steering: inner_ports 0x%x computed hash 0x%x for inner packet. Redirecting to CPU %u",
    //                                             t.ports, hash, hash % num_possible_cpus);

    return bpf_redirect_map(&cpu_map, hash % num_possible_cpus, XDP_PASS);

out:
    return XDP_PASS;
}

/*
 * Alternative to wg_xdp_steering: instead of redirecting the frame ourselves,
 * report the *inner* flow's addresses, protocol and ports as the dissected
 * flow keys of the outer packet. The kernel hashes them into skb->hash, which
 * RPS (and RFS) then use to pick the backlog CPU. Header offsets are left
 * pointing at the real outer headers, and the packet itself is never touched.
 *
 * Everything that isn't a WireGuard data message of a known session is handed
 * back to the kernel's built-in dissector.
 */
SEC("flow_dissector")
int wg_flow_dissector(struct __sk_buff *skb)
{
    struct bpf_flow_keys *keys = skb->flow_keys;
    struct {
        struct iphdr        iph;
        struct udphdr       uh;
        struct message_data wgh;
        u8                  inner[MIN_INNER_PACKET_SIZE];
    } __attribute__((packed, aligned(8))) hdr; // inner IPv4 addrs/ports end up 4-aligned
    struct hash_key hk = {0};
    struct inner_tuple t;
    __le64 counter;

    if (keys->n_proto != bpf_htons(0x0800 /* IPv4 */))
        goto out;
    // Packet may be non-linear (or skb-less, via eth_get_headlen())
    if (bpf_skb_load_bytes(skb, keys->nhoff, &hdr, sizeof(hdr)))
        goto out;
    if (hdr.iph.ihl != 5 || hdr.iph.protocol != 17 /* UDP */)
        goto out;
    if (hdr.iph.frag_off & bpf_htons(0x3fff /* MF | offset */))
        goto out;
    if (hdr.wgh.header.type != MESSAGE_DATA)
        goto out;

    hk.key_idx = hdr.wgh.key_idx;
    hk.incoming_port = bpf_ntohs(hdr.uh.dest);
    // Not 8-aligned inside hdr, and stack accesses must be aligned
    counter = hdr.wgh.counter;

    if (wg_decrypt_inner_tuple(&hk, &counter,
                    (struct iphdr *)hdr.inner, &t) < 0)
        goto out;
    // Only an inner IPv4 header without options has the layout we decrypted
    if (t.ver_ihl != 0x45)
        goto out;

    keys->thoff      = keys->nhoff + sizeof(struct iphdr);
    keys->addr_proto = 0x0800; /* host byte order */
    keys->ip_proto   = t.protocol;
    keys->ipv4_src   = t.saddr;
    keys->ipv4_dst   = t.daddr;
    keys->sport      = t.sport;
    keys->dport      = t.dport;

    return BPF_OK;

out:
    return BPF_FLOW_DISSECTOR_CONTINUE;
}

char LICENSE[] SEC("license") = "GPL";
