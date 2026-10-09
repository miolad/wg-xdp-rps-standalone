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
    ChaCha20_Ctx *cctx;
    u32 chacha_block[16];
    struct iphdr *inner_keystream_iph = (struct iphdr *)chacha_block;
    struct iphdr *inner_iph           = (struct iphdr *)wgh->encrypted_data;
    __be32 inner_saddr, inner_daddr;
    __u8   inner_protocol;
    u32    inner_ports;
    long ret;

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

    cctx = bpf_map_lookup_elem(&crypto_ctxs_percpu, &hk);
    if (!cctx) {
        cctx = bpf_map_lookup_elem(&crypto_ctxs, &hk);
        if (!cctx)
            goto out;

        ret = bpf_map_update_elem(&crypto_ctxs_percpu, &hk, cctx, BPF_ANY);
        if (ret < 0) {
            bpf_printk("wg_xdp_steering: failed to update crypto_ctxs_percpu map: %ld", ret);
            goto out;
        }
    }

    __builtin_memcpy(&cctx->state[14], &wgh->counter, sizeof(wgh->counter));
    ChaCha20_block_next(cctx->state, chacha_block);

    inner_saddr    = inner_iph->saddr          ^ inner_keystream_iph->saddr;
    inner_daddr    = inner_iph->daddr          ^ inner_keystream_iph->daddr;
    inner_protocol = inner_iph->protocol       ^ inner_keystream_iph->protocol;
    inner_ports    = *((u32 *)(inner_iph + 1)) ^
                                    *((u32 *)(inner_keystream_iph + 1));

    // Hash the inner five-tuple
    hash = hash_ntuple(inner_saddr, inner_daddr, inner_protocol,
                                                    inner_ports, hk.key_idx);

    // bpf_printk("wg_xdp_steering: inner_ports 0x%x computed hash 0x%x for inner packet. Redirecting to CPU %u",
    //                                             inner_ports, hash, hash % num_possible_cpus);

    return bpf_redirect_map(&cpu_map, hash % num_possible_cpus, XDP_PASS);

out:
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
