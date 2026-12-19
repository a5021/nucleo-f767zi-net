/* Minimal IPv4: ARP responder + ICMP echo responder.
 * Enough to prove the MAC/DMA path end to end with a real ping.
 */

#include <stdint.h>
#include "net.h"
#include "eth.h"
#include "bsp.h"
#include "util.h"

#define ETH_HDR 14u
#define FRAME_MAX 1536u

static uint8_t my_ip[4] = { 192, 168, 1, 50 };
static uint8_t my_mask[4] = { 255, 255, 255, 0 };
static uint8_t my_gw[4] = { 0, 0, 0, 0 };
static uint8_t my_dns[4] = { 0, 0, 0, 0 };
static uint8_t my_mac[6];
static uint8_t rx_frame[FRAME_MAX];
static uint8_t tx_frame[FRAME_MAX];
static uint32_t n_arp, n_icmp, n_other;

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t sum16(const uint8_t *p, uint32_t n, uint32_t sum)
{
    while (n > 1u) {
        sum += rd16(p);
        p += 2;
        n -= 2;
    }
    if (n)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)~sum;
}

void net_init(void)
{
    eth_get_mac(my_mac);
}

void net_set_ip(const uint8_t ip[4])
{
    for (int i = 0; i < 4; i++)
        my_ip[i] = ip[i];
}

const uint8_t *net_ip(void) { return my_ip; }
const uint8_t *net_mac(void) { return my_mac; }
const uint8_t *net_mask(void) { return my_mask; }
const uint8_t *net_gateway(void) { return my_gw; }
const uint8_t *net_dns(void) { return my_dns; }

void net_set_mask(const uint8_t m[4])
{
    for (int i = 0; i < 4; i++)
        my_mask[i] = m[i];
}

void net_set_gateway(const uint8_t gw[4])
{
    for (int i = 0; i < 4; i++)
        my_gw[i] = gw[i];
}

void net_set_dns(const uint8_t dns[4])
{
    for (int i = 0; i < 4; i++)
        my_dns[i] = dns[i];
}

uint32_t net_counters(uint32_t *arp, uint32_t *icmp, uint32_t *other)
{
    if (arp) *arp = n_arp;
    if (icmp) *icmp = n_icmp;
    if (other) *other = n_other;
    return n_arp + n_icmp + n_other;
}

static void answer_arp(const uint8_t *req)
{
    uint8_t *f = tx_frame;

    for (int i = 0; i < 6; i++) {
        f[i] = req[6 + i];    /* dst = requester */
        f[6 + i] = my_mac[i]; /* src = us */
    }
    wr16(f + 12, 0x0806);

    uint8_t *a = f + ETH_HDR;
    wr16(a + 0, 1);          /* htype: ethernet */
    wr16(a + 2, 0x0800);     /* ptype: IPv4 */
    a[4] = 6;
    a[5] = 4;
    wr16(a + 6, 2);          /* reply */
    for (int i = 0; i < 6; i++) {
        a[8 + i] = my_mac[i];    /* sha */
        a[18 + i] = req[22 + i]; /* tha = requester sha */
    }
    for (int i = 0; i < 4; i++) {
        a[14 + i] = my_ip[i];    /* spa */
        a[24 + i] = req[28 + i]; /* tpa = requester spa */
    }

    eth_send(f, ETH_HDR + 28u);
}

static void answer_icmp(const uint8_t *req, uint32_t len)
{
    if (len < ETH_HDR + 20u + 8u)
        return;

    const uint8_t *ip = req + ETH_HDR;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    if ((ip[0] >> 4) != 4u || ihl < 20u || len < ETH_HDR + ihl + 8u)
        return;
    if (ip[9] != 1u) /* not ICMP */
        return;

    const uint8_t *icmp = ip + ihl;
    if (icmp[0] != 8u) /* only echo request */
        return;

    uint32_t icmp_len = rd16(ip + 2); /* total IP length */
    if (icmp_len < ihl + 8u || icmp_len > len - ETH_HDR)
        icmp_len = len - ETH_HDR;
    icmp_len -= ihl;

    uint8_t *f = tx_frame;
    for (int i = 0; i < 6; i++) {
        f[i] = req[6 + i];
        f[6 + i] = my_mac[i];
    }
    wr16(f + 12, 0x0800);

    uint8_t *oip = f + ETH_HDR;
    for (uint32_t i = 0; i < ihl; i++)
        oip[i] = ip[i];
    for (int i = 0; i < 4; i++) {
        oip[12 + i] = ip[16 + i]; /* src <- their dst */
        oip[16 + i] = ip[12 + i]; /* dst <- their src */
    }
    oip[8] = 64;
    wr16(oip + 10, 0);
    wr16(oip + 10, fold(sum16(oip, ihl, 0)));

    uint8_t *oic = oip + ihl;
    for (uint32_t i = 0; i < icmp_len; i++)
        oic[i] = icmp[i];
    oic[0] = 0; /* echo reply */
    wr16(oic + 2, 0);
    wr16(oic + 2, fold(sum16(oic, icmp_len, 0)));

    eth_send(f, ETH_HDR + ihl + icmp_len);
}

/* ---- outbound ARP + ICMP echo -------------------------------------- */

static uint8_t peer_mac[6];             /* MAC of the peer being contacted */

#define ARP_CACHE_SIZE 8u
#define ARP_TTL_MS     60000u
struct arp_cache_entry {
    uint8_t ip[4];
    uint8_t mac[6];
    uint32_t expires;
};
static struct arp_cache_entry arp_cache[ARP_CACHE_SIZE];
static unsigned arp_cache_next;

static int ip_eq(const uint8_t a[4], const uint8_t b[4])
{
    for (int i = 0; i < 4; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void ip_cpy(uint8_t dst[4], const uint8_t src[4])
{
    for (int i = 0; i < 4; i++)
        dst[i] = src[i];
}

/* Length of the IPv4 payload (L4 header + data) taken from the IPv4
 * header. Ethernet pads frames shorter than 60 bytes, so the frame length
 * is not the datagram length. Fragments are not handled: 0 is returned
 * for them and for malformed headers. */
static uint32_t ip_payload_len(const uint8_t *ip, uint32_t frame_l4)
{
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    uint32_t tot = rd16(ip + 2);
    if ((ip[0] >> 4) != 4u || ihl < 20u || tot < ihl || tot > frame_l4)
        return 0;
    if (rd16(ip + 6) & 0x3FFFu)     /* MF or fragment offset */
        return 0;
    return tot - ihl;
}

/* Wait until a frame arrives, returning its length or -1 on timeout.
   Link supervision keeps running: a command must not block the link task. */
static int next_frame(uint32_t deadline)
{
    while ((int32_t)(deadline - g_ms) > 0) {
        eth_link_task();
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len >= (int)ETH_HDR)
            return len;
    }
    return -1;
}

static int arp_send_request(const uint8_t ip[4])
{
    uint8_t *f = tx_frame;

    for (int i = 0; i < 6; i++)
        f[i] = 0xFF;                      /* broadcast */
    for (int i = 0; i < 6; i++)
        f[6 + i] = my_mac[i];
    wr16(f + 12, 0x0806);

    uint8_t *a = f + ETH_HDR;
    wr16(a + 0, 1);
    wr16(a + 2, 0x0800);
    a[4] = 6;
    a[5] = 4;
    wr16(a + 6, 1);                       /* request */
    for (int i = 0; i < 6; i++) {
        a[8 + i] = my_mac[i];
        a[18 + i] = 0;
    }
    ip_cpy(&a[14], my_ip);
    ip_cpy(&a[24], ip);
    return eth_send(f, ETH_HDR + 28u);
}

static int arp_lookup(const uint8_t ip[4], uint32_t timeout_ms)
{
    if (arp_send_request(ip) < 0)
        return -1;

    uint32_t deadline = g_ms + timeout_ms;
    for (;;) {
        int len = next_frame(deadline);
        if (len < 0)
            return -1;
        if (len < (int)(ETH_HDR + 28u) || rd16(rx_frame + 12) != 0x0806u)
            continue;
        const uint8_t *r = rx_frame + ETH_HDR;
        if (rd16(r + 6) != 2u || !ip_eq(&r[24], my_ip) || !ip_eq(&r[14], ip))
            continue;
        for (int i = 0; i < 6; i++)
            peer_mac[i] = r[8 + i];
        return 0;
    }
}

static int arp_cache_find(const uint8_t ip[4])
{
    for (unsigned i = 0; i < ARP_CACHE_SIZE; i++)
        if (ip_eq(arp_cache[i].ip, ip) &&
            (int32_t)(arp_cache[i].expires - g_ms) > 0)
            return (int)i;
    return -1;
}

static void arp_cache_put(const uint8_t ip[4], const uint8_t mac[6])
{
    int slot = -1;
    for (unsigned i = 0; i < ARP_CACHE_SIZE; i++)
        if (ip_eq(arp_cache[i].ip, ip)) {
            slot = (int)i;
            break;
        }
    if (slot < 0) {
        for (unsigned i = 0; i < ARP_CACHE_SIZE; i++)
            if (arp_cache[i].expires == 0u) {
                slot = (int)i;
                break;
            }
    }
    if (slot < 0) {
        slot = (int)(arp_cache_next % ARP_CACHE_SIZE);
        arp_cache_next++;
    }
    ip_cpy(arp_cache[slot].ip, ip);
    for (int i = 0; i < 6; i++)
        arp_cache[slot].mac[i] = mac[i];
    arp_cache[slot].expires = g_ms + ARP_TTL_MS;
}

unsigned net_arp_table(struct net_arp_show *out, unsigned max)
{
    unsigned n = 0;
    for (unsigned i = 0; i < ARP_CACHE_SIZE && n < max; i++) {
        if (arp_cache[i].expires == 0u ||
            (int32_t)(arp_cache[i].expires - g_ms) <= 0)
            continue;
        ip_cpy(out[n].ip, arp_cache[i].ip);
        for (int k = 0; k < 6; k++)
            out[n].mac[k] = arp_cache[i].mac[k];
        out[n].ttl_ms = arp_cache[i].expires - g_ms;
        n++;
    }
    return n;
}

static int peer_ready(const uint8_t ip[4], uint32_t timeout_ms)
{
    int slot = arp_cache_find(ip);
    if (slot >= 0) {
        for (int i = 0; i < 6; i++)
            peer_mac[i] = arp_cache[slot].mac[i];
        return 0;
    }
    if (arp_lookup(ip, timeout_ms) != 0)
        return -1;
    arp_cache_put(ip, peer_mac);
    return 0;
}

static void next_hop(const uint8_t dst[4], uint8_t hop[4]);

/* Build and send one ICMP echo request with the given TTL. */
static int ping_send(const uint8_t ip[4], uint16_t seq, uint8_t ttl)
{
    static const uint8_t payload[32] = {
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
        'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
        'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't',
        'u', 'v' };
    const uint32_t iplen = 20u + 8u + sizeof payload;
    uint8_t *f = tx_frame;

    for (int i = 0; i < 6; i++) {
        f[i] = peer_mac[i];
        f[6 + i] = my_mac[i];
    }
    wr16(f + 12, 0x0800);

    uint8_t *ip_h = f + ETH_HDR;
    ip_h[0] = 0x45;
    ip_h[1] = 0;
    wr16(ip_h + 2, (uint16_t)iplen);
    wr16(ip_h + 4, seq);                  /* id: unique per request */
    wr16(ip_h + 6, 0);
    ip_h[8] = ttl;
    ip_h[9] = 1;                          /* ICMP */
    ip_h[10] = 0;
    ip_h[11] = 0;
    ip_cpy(&ip_h[12], my_ip);             /* src */
    ip_cpy(&ip_h[16], ip);                /* dst */
    wr16(ip_h + 10, fold(sum16(ip_h, 20u, 0)));

    uint8_t *ic = ip_h + 20u;
    ic[0] = 8;                            /* echo request */
    ic[1] = 0;
    wr16(ic + 2, 0);
    wr16(ic + 4, 0x1234);                 /* identifier */
    wr16(ic + 6, seq);
    for (uint32_t i = 0; i < sizeof payload; i++)
        ic[8 + i] = payload[i];
    wr16(ic + 2, fold(sum16(ic, 8u + sizeof payload, 0)));

    return eth_send(f, ETH_HDR + iplen);
}

int net_ping(const uint8_t ip[4], uint16_t seq, uint32_t timeout_ms,
             uint32_t *rtt_ms)
{
    uint8_t gw[4];

    next_hop(ip, gw);
    if (peer_ready(gw, timeout_ms) != 0)
        return -1;

    uint32_t t0 = g_ms;
    if (ping_send(ip, seq, 64) < 0)
        return -1;

    uint32_t deadline = t0 + timeout_ms;
    for (;;) {
        int len = next_frame(deadline);
        if (len < 0)
            return -1;
        if (len < (int)(ETH_HDR + 28u) || rd16(rx_frame + 12) != 0x0800u)
            continue;
        const uint8_t *r = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(r[0] & 0x0Fu) * 4u;
        if (r[9] != 1u || ihl < 20u || len < (int)(ETH_HDR + ihl + 8u))
            continue;
        const uint8_t *ri = r + ihl;
        if (ri[0] != 0u || rd16(ri + 4) != 0x1234u || rd16(ri + 6) != seq)
            continue;
        if (!ip_eq(&r[12], ip))
            continue;
        if (rtt_ms)
            *rtt_ms = g_ms - t0;
        return 0;
    }
}

/* One traceroute probe: send an ICMP echo request to dst with the given
 * TTL. A router on the way answers with ICMP time-exceeded (type 11)
 * quoting our probe; the destination answers with an echo reply (type 0).
 * On success hop[] gets the answering address, *reached is 1 for the
 * destination itself. 0 = an answer arrived, -1 = timeout. */
int net_trace_hop(const uint8_t dst[4], uint16_t seq, uint8_t ttl,
                  uint32_t timeout_ms, uint8_t hop[4], int *reached,
                  uint32_t *rtt_ms)
{
    uint8_t gw[4];

    next_hop(dst, gw);
    if (peer_ready(gw, timeout_ms) != 0)
        return -1;

    uint32_t t0 = g_ms;
    if (ping_send(dst, seq, ttl) < 0)
        return -1;

    uint32_t deadline = t0 + timeout_ms;
    for (;;) {
        int len = next_frame(deadline);
        if (len < 0)
            return -1;
        uint16_t et = rd16(rx_frame + 12);
        if (et == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (et != 0x0800u)
            continue;
        const uint8_t *r = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(r[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(r, (uint32_t)len - ETH_HDR);
        if (r[9] != 1u || ihl < 20u || l4 < 8u || !ip_eq(&r[16], my_ip))
            continue;
        const uint8_t *ri = r + ihl;

        if (ri[0] == 0u) {                      /* echo reply */
            if (rd16(ri + 4) == 0x1234u && rd16(ri + 6) == seq &&
                ip_eq(&r[12], dst)) {
                ip_cpy(hop, &r[12]);
                if (rtt_ms)
                    *rtt_ms = g_ms - t0;
                if (reached)
                    *reached = 1;
                return 0;
            }
            continue;
        }
        if (ri[0] == 11u) {                     /* time exceeded */
            if (l4 < 8u + 20u + 8u)
                continue;
            const uint8_t *in = ri + 8u;        /* original IP header */
            uint32_t in_ihl = (uint32_t)(in[0] & 0x0Fu) * 4u;
            if ((in[0] >> 4) != 4u || in_ihl < 20u ||
                l4 < 8u + in_ihl + 8u)
                continue;
            if (in[9] != 1u || !ip_eq(&in[16], dst))
                continue;
            const uint8_t *ii = in + in_ihl;
            if (ii[0] != 8u || rd16(ii + 4) != 0x1234u ||
                rd16(ii + 6) != seq)
                continue;
            ip_cpy(hop, &r[12]);
            if (rtt_ms)
                *rtt_ms = g_ms - t0;
            if (reached)
                *reached = 0;
            return 0;
        }
    }
}

/* ---- outbound TCP connect test ------------------------------------- */

static uint16_t tcp_csum(const uint8_t *tcp, uint32_t len,
                         const uint8_t *src, const uint8_t *dst)
{
    uint8_t ph[12];
    for (int i = 0; i < 4; i++) {
        ph[i] = src[i];
        ph[4 + i] = dst[i];
    }
    ph[8] = 0;
    ph[9] = 6;                    /* protocol: TCP */
    wr16(ph + 10, (uint16_t)len);
    return fold(sum16(tcp, len, sum16(ph, 12u, 0)));
}

static int tcp_seg_raw(const uint8_t dmac[6], const uint8_t ip[4],
                       uint16_t sport, uint16_t dport, uint32_t seq,
                       uint32_t ack, uint8_t flags, const void *payload,
                       uint32_t len)
{
    const uint32_t iplen = 20u + 20u + len;
    uint8_t *f = tx_frame;

    if (ETH_HDR + iplen > FRAME_MAX)
        return -1;

    for (int i = 0; i < 6; i++) {
        f[i] = dmac[i];
        f[6 + i] = my_mac[i];
    }
    wr16(f + 12, 0x0800);

    uint8_t *h = f + ETH_HDR;
    h[0] = 0x45;
    h[1] = 0;
    wr16(h + 2, (uint16_t)iplen);
    wr16(h + 4, (uint16_t)seq);
    wr16(h + 6, 0);
    h[8] = 64;
    h[9] = 6;                     /* TCP */
    h[10] = 0;
    h[11] = 0;
    ip_cpy(&h[12], my_ip);
    ip_cpy(&h[16], ip);
    wr16(h + 10, fold(sum16(h, 20u, 0)));

    uint8_t *t = h + 20u;
    wr16(t + 0, sport);
    wr16(t + 2, dport);
    wr32(t + 4, seq);
    wr32(t + 8, ack);
    t[12] = 5u << 4;              /* data offset 5, no options */
    t[13] = flags;
    wr16(t + 14, 4096u);          /* window */
    wr16(t + 16, 0);
    wr16(t + 18, 0);
    if (len)
        memcpy(t + 20u, payload, len);
    wr16(t + 16, tcp_csum(t, 20u + len, my_ip, ip));

    return eth_send(f, ETH_HDR + iplen);
}

static int tcp_seg(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                   uint32_t seq, uint32_t ack, uint8_t flags,
                   const void *payload, uint32_t len)
{
    return tcp_seg_raw(peer_mac, ip, sport, dport, seq, ack, flags,
                       payload, len);
}

static int tcp_send(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                    uint32_t seq, uint32_t ack, uint8_t flags)
{
    return tcp_seg(ip, sport, dport, seq, ack, flags, 0, 0);
}

int net_tcping(const uint8_t ip[4], uint16_t port, uint32_t timeout_ms,
               uint32_t *rtt_ms)
{
    static uint16_t next_sport = 41000u;
    uint8_t gw[4];

    next_hop(ip, gw);
    if (peer_ready(gw, timeout_ms) != 0)
        return -1;

    uint16_t sport = next_sport++;
    if (next_sport > 60000u)
        next_sport = 41000u;
    uint32_t isn = 0x10000000u + g_ms;

    uint32_t t0 = g_ms;
    if (tcp_send(ip, sport, port, isn, 0, 0x02) < 0)   /* SYN */
        return -1;

    uint32_t deadline = t0 + timeout_ms;
    for (;;) {
        int len = next_frame(deadline);
        if (len < 0)
            return -1;
        if (len < (int)(ETH_HDR + 40u) || rd16(rx_frame + 12) != 0x0800u)
            continue;
        const uint8_t *r = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(r[0] & 0x0Fu) * 4u;
        if (r[9] != 6u || ihl < 20u || len < (int)(ETH_HDR + ihl + 20u))
            continue;
        if (!ip_eq(&r[12], ip))
            continue;
        const uint8_t *t = r + ihl;
        if (rd16(t + 0) != port || rd16(t + 2) != sport)
            continue;
        if (rtt_ms)
            *rtt_ms = g_ms - t0;

        uint8_t flags = t[13];
        if (flags & 0x04u)                       /* RST: port closed */
            return 1;
        if ((flags & 0x12u) == 0x12u && rd32(t + 8) == isn + 1u) {
            /* SYN-ACK: open. The ACK must confirm our SYN; a SYN-ACK
               with any other acknowledgement is not a reply to us. */
            /* close our side immediately: RST|ACK, no state is kept */
            tcp_send(ip, sport, port, isn + 1u, rd32(t + 4) + 1u, 0x14);
            return 0;
        }
    }
}

/* ---- TCP client: active open, data, close --------------------------- */

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_MSS 512u
#define TCP_LOCAL_PORT 5303u
#define TCP_RETRIES 5u

/* Source ports: a fresh one per connection, so a reconnect to the same
 * server port right after a close is not blocked by the peer's TIME_WAIT. */
static uint16_t tcp_local_port = TCP_LOCAL_PORT;

static void tcp_ack(struct net_tcp *c)
{
    tcp_seg(c->ip, c->sport, c->dport, c->seq, c->ack, TCP_ACK, 0, 0);
}

/* Wait for one segment of this connection until deadline and process it.
 * In-order data goes to sink and is acknowledged; duplicate or out-of-order
 * data is answered with a duplicate ACK. Returns 1 if a segment was
 * processed, 0 on timeout and -1 when the peer sent RST. */
static int tcp_pump(struct net_tcp *c, uint32_t deadline,
                    net_tcp_sink sink, void *ctx)
{
    while ((int32_t)(deadline - g_ms) > 0) {
        eth_link_task();
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR)
            continue;
        uint16_t type = rd16(rx_frame + 12);

        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type != 0x0800u)
            continue;

        const uint8_t *r = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(r[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(r, (uint32_t)len - ETH_HDR);
        if (r[9] != 6u || ihl < 20u || l4 < 20u)
            continue;
        if (!ip_eq(&r[12], c->ip) || !ip_eq(&r[16], my_ip))
            continue;

        const uint8_t *t = r + ihl;
        if (rd16(t + 0) != c->dport || rd16(t + 2) != c->sport)
            continue;
        uint32_t thl = (uint32_t)(t[12] >> 4) * 4u;
        if (thl < 20u || l4 < thl)
            continue;

        const uint8_t *data = t + thl;
        uint32_t dlen = l4 - thl;
        uint8_t flags = t[13];
        uint32_t pseq = rd32(t + 4);
        uint32_t pack = rd32(t + 8);

        if (flags & TCP_RST) {
            c->state = NET_TCP_RESET;
            return -1;
        }
        if (flags & TCP_SYN) {
            if (c->state == NET_TCP_SYN_SENT && (flags & TCP_ACK) &&
                pack == c->seq + 1u) {
                c->ack = pseq + 1u;
                c->seq += 1u;          /* our SYN took one sequence */
                c->snd_acked = c->seq;
                c->snd_max = c->seq;
                c->state = NET_TCP_OPEN;
                tcp_ack(c);
                return 1;
            }
            continue;
        }
        if (flags & TCP_ACK) {
            if ((int32_t)(pack - c->snd_acked) > 0 &&
                (int32_t)(pack - c->snd_max) <= 0)
                c->snd_acked = pack;
        }
        if (c->state < NET_TCP_OPEN)
            continue;

        if (dlen || (flags & TCP_FIN)) {
            if (pseq == c->ack) {
                if (dlen) {
                    if (sink)
                        sink(data, dlen, ctx);
                    c->rx_total += dlen;
                    c->ack += dlen;
                }
                if (flags & TCP_FIN) {
                    c->ack += 1u;
                    c->state = NET_TCP_PEER_FIN;
                }
                tcp_ack(c);
                return 1;
            }
            /* Duplicate (already delivered) or out of order: tell the peer
               again what we expect. */
            tcp_ack(c);
            return 1;
        }
        return 1;                      /* pure ACK */
    }
    return 0;
}

int net_tcp_open(struct net_tcp *c, const uint8_t ip[4], uint16_t port,
                 uint32_t timeout_ms)
{
    for (int i = 0; i < 4; i++)
        c->ip[i] = ip[i];
    c->sport = tcp_local_port++;
    if (tcp_local_port < TCP_LOCAL_PORT || tcp_local_port > 60000u)
        tcp_local_port = TCP_LOCAL_PORT;
    c->dport = port;
    c->seq = 0x20000000u + g_ms;
    c->ack = 0;
    c->snd_acked = c->seq;
    c->snd_max = c->seq;
    c->rx_total = 0;
    c->state = NET_TCP_SYN_SENT;

    uint8_t gw[4];
    next_hop(ip, gw);
    if (peer_ready(gw, timeout_ms) != 0) {
        c->state = NET_TCP_CLOSED;
        return -1;
    }

    unsigned tries = 0;
    for (;;) {
        c->snd_max = c->seq + 1u;      /* the SYN takes one sequence */
        if (tcp_seg(ip, c->sport, port, c->seq, 0, TCP_SYN, 0, 0) < 0)
            return -1;
        uint32_t deadline = g_ms + timeout_ms;
        while ((int32_t)(deadline - g_ms) > 0 &&
               c->state == NET_TCP_SYN_SENT)
            tcp_pump(c, deadline, 0, 0);
        if (c->state == NET_TCP_OPEN)
            return 0;
        if (c->state == NET_TCP_RESET)
            return 1;                  /* RST: the port is closed */
        if (++tries > TCP_RETRIES) {
            c->state = NET_TCP_CLOSED;
            return -1;
        }
    }
}

/* Send len bytes in 512-byte segments, one unacknowledged at a time. Data
 * from the peer that arrives meanwhile is delivered to sink. 0 = acked,
 * -1 = timeout, -2 = connection closed or reset. */
int net_tcp_send(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                 const void *data, uint32_t len, uint32_t timeout_ms)
{
    const uint8_t *p = (const uint8_t *)data;

    while (len) {
        uint32_t chunk = len > TCP_MSS ? TCP_MSS : len;
        uint32_t s0 = c->seq;
        uint32_t need = s0 + chunk;
        unsigned tries = 0;
        int done = 0;

        for (;;) {
            c->snd_max = need;
            if (tcp_seg(c->ip, c->sport, c->dport, s0, c->ack,
                        TCP_ACK | TCP_PSH, p, chunk) < 0)
                return -1;
            uint32_t deadline = g_ms + timeout_ms;
            while ((int32_t)(deadline - g_ms) > 0) {
                if ((int32_t)(c->snd_acked - need) >= 0)
                    break;
                if (c->state == NET_TCP_RESET || c->state == NET_TCP_PEER_FIN)
                    break;
                tcp_pump(c, deadline, sink, ctx);
            }
            if ((int32_t)(c->snd_acked - need) >= 0) {
                done = 1;
                break;
            }
            if (c->state == NET_TCP_RESET || c->state == NET_TCP_PEER_FIN)
                return -2;
            if (++tries > TCP_RETRIES)
                return -1;
        }
        if (!done)
            return -1;
        c->seq = need;
        p += chunk;
        len -= chunk;
    }
    return 0;
}

/* Wait until rx_total reaches want, the peer closes or the timeout strikes.
 * 0 = want reached, 1 = peer closed early (FIN), 2 = reset, -1 = timeout. */
int net_tcp_send_bulk(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                      const void *data, uint32_t len, uint32_t timeout_ms)
{
    const uint8_t *p = (const uint8_t *)data;
    const uint32_t win = 4096u;

    while (len) {
        uint32_t block = len > win ? win : len;
        uint32_t s0 = c->seq;
        uint32_t end = s0 + block;
        unsigned tries = 0;
        int done = 0;

        for (;;) {
            c->snd_max = end;
            for (uint32_t off = 0; off < block;) {
                uint32_t chunk = block - off > TCP_MSS ? TCP_MSS : block - off;
                if (tcp_seg(c->ip, c->sport, c->dport, s0 + off, c->ack,
                            TCP_ACK | TCP_PSH, p + off, chunk) < 0)
                    return -1;
                off += chunk;
            }
            uint32_t deadline = g_ms + timeout_ms;
            while ((int32_t)(deadline - g_ms) > 0) {
                if ((int32_t)(c->snd_acked - end) >= 0)
                    break;
                if (c->state == NET_TCP_RESET || c->state == NET_TCP_PEER_FIN)
                    break;
                tcp_pump(c, deadline, sink, ctx);
            }
            if ((int32_t)(c->snd_acked - end) >= 0) {
                done = 1;
                break;
            }
            if (c->state == NET_TCP_RESET || c->state == NET_TCP_PEER_FIN)
                return -2;
            if (++tries > TCP_RETRIES)
                return -1;
        }
        if (!done)
            return -1;
        c->seq = end;
        p += block;
        len -= block;
    }
    return 0;
}

int net_tcp_recv(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                 uint32_t want, uint32_t timeout_ms)
{
    unsigned tries = 0;

    while (c->rx_total < want) {
        if (c->state == NET_TCP_PEER_FIN)
            return 1;
        if (c->state == NET_TCP_RESET)
            return 2;
        uint32_t deadline = g_ms + timeout_ms;
        while ((int32_t)(deadline - g_ms) > 0) {
            if (c->rx_total >= want || c->state != NET_TCP_OPEN)
                break;
            tcp_pump(c, deadline, sink, ctx);
        }
        if (c->rx_total >= want)
            return 0;
        if (c->state == NET_TCP_PEER_FIN)
            return 1;
        if (c->state == NET_TCP_RESET)
            return 2;
        if (++tries > TCP_RETRIES)
            return -1;
        tcp_ack(c);                    /* duplicate ACK: nudge the peer */
    }
    return 0;
}

int net_tcp_recv_for(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                     uint32_t duration_ms)
{
    uint32_t end = g_ms + duration_ms;

    while ((int32_t)(end - g_ms) > 0) {
        if (c->state == NET_TCP_PEER_FIN)
            return 0;
        if (c->state == NET_TCP_RESET || c->state != NET_TCP_OPEN)
            return 2;
        tcp_pump(c, end, sink, ctx);
    }
    if (c->state == NET_TCP_PEER_FIN)
        return 0;
    if (c->state == NET_TCP_RESET || c->state != NET_TCP_OPEN)
        return 2;
    return 1;
}

void net_tcp_close(struct net_tcp *c, uint32_t timeout_ms)
{
    if (c->state == NET_TCP_OPEN) {
        uint32_t s0 = c->seq;
        c->snd_max = s0 + 1u;
        tcp_seg(c->ip, c->sport, c->dport, s0, c->ack,
                TCP_FIN | TCP_ACK, 0, 0);
        c->seq = s0 + 1u;
        uint32_t deadline = g_ms + timeout_ms;
        while ((int32_t)(deadline - g_ms) > 0) {
            if (c->snd_acked == c->seq && c->state == NET_TCP_PEER_FIN)
                break;
            if (c->state == NET_TCP_RESET)
                break;
            tcp_pump(c, deadline, 0, 0);
        }
    } else if (c->state == NET_TCP_PEER_FIN) {
        /* the peer closed first: finish our half with a FIN, no waiting */
        uint32_t s0 = c->seq;
        c->snd_max = s0 + 1u;
        tcp_seg(c->ip, c->sport, c->dport, s0, c->ack,
                TCP_FIN | TCP_ACK, 0, 0);
        c->seq = s0 + 1u;
    }
    c->state = NET_TCP_CLOSED;
}

int net_tcpecho(const uint8_t server[4], uint16_t port,
                const void *payload, uint32_t len, net_tcp_sink sink,
                void *ctx, uint32_t *echoed_out, uint32_t timeout_ms)
{
    struct net_tcp c;

    if (!payload || !len || len > 4096u)
        return -3;
    if (echoed_out)
        *echoed_out = 0;

    int rc = net_tcp_open(&c, server, port, timeout_ms);
    if (rc != 0)
        return rc;                     /* 1 = refused, -1 = no answer */

    int sr = net_tcp_send(&c, sink, ctx, payload, len, timeout_ms);
    int rr = 0;
    if (sr == 0)
        rr = net_tcp_recv(&c, sink, ctx, len, timeout_ms);
    net_tcp_close(&c, timeout_ms);

    if (echoed_out)
        *echoed_out = c.rx_total;
    if (sr != 0)
        return sr == -2 ? 2 : -1;
    if (c.rx_total >= len)
        return 0;
    if (rr == 1 || rr == 2)
        return 2;                      /* closed or reset before the full echo */
    return -1;
}

/* Receive without a known length until the peer closes (FIN). 0 = closed
 * in order, 2 = reset, -1 = timeout after 5 retries of duplicate ACKs. */
int net_tcp_recv_all(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                     uint32_t timeout_ms)
{
    unsigned tries = 0;

    for (;;) {
        if (c->state == NET_TCP_PEER_FIN)
            return 0;
        if (c->state != NET_TCP_OPEN)
            return 2;
        uint32_t before = c->rx_total;
        uint32_t deadline = g_ms + timeout_ms;
        while ((int32_t)(deadline - g_ms) > 0 && c->state == NET_TCP_OPEN)
            tcp_pump(c, deadline, sink, ctx);
        if (c->state == NET_TCP_PEER_FIN)
            return 0;
        if (c->state != NET_TCP_OPEN)
            return 2;
        if (c->rx_total != before) {
            tries = 0;                 /* progress within this window */
            continue;
        }
        if (++tries > TCP_RETRIES)
            return -1;
        tcp_ack(c);                    /* duplicate ACK: nudge the peer */
    }
}

/* Minimal passive TCP echo server: listens on port for up to duration_ms,
 * takes one connection, delivers received data to sink, echoes it back
 * and closes on FIN. Returns 1 when a connection was served, 0 otherwise;
 * *bytes_out gets the echoed byte count. */
int net_tcp_echo_srv(uint16_t port, uint32_t duration_ms,
                     net_tcp_sink sink, void *ctx, uint32_t *bytes_out)
{
    static uint8_t last[TCP_MSS];
    uint32_t t0 = g_ms;
    unsigned conns = 0;
    uint32_t total = 0;
    uint8_t pip[4] = { 0, 0, 0, 0 };
    uint8_t pmac[6] = { 0, 0, 0, 0, 0, 0 };
    uint16_t pport = 0;
    uint32_t srv_seq = 0, cli_next = 0;
    int have_conn = 0, have_last = 0;
    uint32_t last_len = 0, last_seq = 0;

    while (conns == 0u && g_ms - t0 < duration_ms) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t et = rd16(rx_frame + 12);
        if (et == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (et != 0x0800u)
            continue;

        const uint8_t *r = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(r[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(r, (uint32_t)len - ETH_HDR);
        if (ihl < 20u || l4 < 8u || !ip_eq(&r[16], my_ip))
            continue;
        if (r[9] == 1u && r[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (r[9] != 6u || l4 < 20u)
            continue;

        const uint8_t *t = r + ihl;
        if (rd16(t + 2) != port)
            continue;
        uint32_t thl = (uint32_t)(t[12] >> 4) * 4u;
        if (thl < 20u || l4 < thl)
            continue;
        const uint8_t *data = t + thl;
        uint32_t dlen = l4 - thl;
        uint8_t flags = t[13];
        uint32_t seq = rd32(t + 4);
        uint16_t from = rd16(t);

        if (flags & TCP_RST) {
            have_conn = 0;
            continue;
        }
        if (flags & TCP_SYN) {
            if (!have_conn) {
                ip_cpy(pip, &r[12]);
                for (int i = 0; i < 6; i++)
                    pmac[i] = rx_frame[6 + i];
                pport = from;
                srv_seq = 0x30000000u + g_ms;
                cli_next = seq + 1u;
                have_conn = 1;
                have_last = 0;
                tcp_seg_raw(pmac, pip, port, pport, srv_seq, cli_next,
                            TCP_SYN | TCP_ACK, 0, 0);
                srv_seq++;
            }
            continue;
        }
        if (!have_conn || !ip_eq(&r[12], pip) || from != pport)
            continue;

        if (flags & TCP_FIN) {
            if (seq == cli_next)
                cli_next += dlen + 1u;
            else if (seq + dlen == cli_next)
                cli_next += 1u;
            tcp_seg_raw(pmac, pip, port, pport, srv_seq, cli_next,
                        TCP_ACK, 0, 0);
            tcp_seg_raw(pmac, pip, port, pport, srv_seq, cli_next,
                        TCP_FIN | TCP_ACK, 0, 0);
            srv_seq++;
            have_conn = 0;
            conns++;
            continue;
        }
        if (dlen) {
            if (seq == cli_next) {
                if (sink)
                    sink(data, dlen, ctx);
                total += dlen;
                cli_next += dlen;
                uint32_t off = 0;
                while (off < dlen) {
                    uint32_t n = dlen - off > TCP_MSS ? TCP_MSS : dlen - off;
                    last_seq = srv_seq;
                    last_len = n;
                    if (n <= sizeof last)
                        memcpy(last, data + off, n);
                    have_last = 1;
                    tcp_seg_raw(pmac, pip, port, pport, srv_seq, cli_next,
                                TCP_PSH | TCP_ACK, data + off, n);
                    srv_seq += n;
                    off += n;
                }
            } else {
                tcp_seg_raw(pmac, pip, port, pport, srv_seq, cli_next,
                            TCP_ACK, 0, 0);
            }
            continue;
        }
        if (have_last && (int32_t)(rd32(t + 8) - srv_seq) < 0)
            tcp_seg_raw(pmac, pip, port, pport, last_seq, cli_next,
                        TCP_PSH | TCP_ACK, last, last_len);
    }
    if (bytes_out)
        *bytes_out = total;
    return (int)conns;
}

/* ---- small background socket table + services ----------------------- */

#define NET_SOCK_MAX 8u
struct net_sock {
    uint8_t used;
    uint8_t proto;
    uint8_t state;
    uint8_t rip[4];
    uint16_t lport, rport;
    uint32_t rx_bytes, tx_bytes;
    uint32_t expires;
};
static struct net_sock socks[NET_SOCK_MAX];

struct bg_tcp_echo {
    int active;
    int connected;
    uint16_t port;
    struct net_sock *sk;
    uint8_t pmac[6];
    uint8_t pip[4];
    uint16_t pport;
    uint32_t srv_seq, cli_next;
    uint32_t last_seq, last_len;
    uint8_t last[TCP_MSS];
    int have_last;
};
static struct bg_tcp_echo bg_tcp;

static struct net_sock *sock_alloc(uint8_t proto, uint16_t lport,
                                   uint32_t expires)
{
    for (unsigned i = 0; i < NET_SOCK_MAX; i++) {
        if (!socks[i].used) {
            struct net_sock *s = &socks[i];
            s->used = 1;
            s->proto = proto;
            s->state = (proto == NET_SOCK_PROTO_UDP) ?
                       NET_SOCK_STATE_UDP : NET_SOCK_STATE_LISTEN;
            for (int k = 0; k < 4; k++)
                s->rip[k] = 0;
            s->lport = lport;
            s->rport = 0;
            s->rx_bytes = s->tx_bytes = 0;
            s->expires = expires;
            return s;
        }
    }
    return 0;
}

static void sock_expire(void)
{
    for (unsigned i = 0; i < NET_SOCK_MAX; i++) {
        struct net_sock *s = &socks[i];
        if (!s->used || (int32_t)(s->expires - g_ms) > 0)
            continue;
        if (bg_tcp.active && bg_tcp.sk == s) {
            bg_tcp.active = 0;
            bg_tcp.connected = 0;
            bg_tcp.sk = 0;
        }
        s->used = 0;
    }
}

unsigned net_sock_table(struct net_sock_info *out, unsigned max)
{
    unsigned n = 0;
    sock_expire();
    for (unsigned i = 0; i < NET_SOCK_MAX && n < max; i++) {
        struct net_sock *s = &socks[i];
        if (!s->used)
            continue;
        struct net_sock_info *o = &out[n++];
        o->proto = s->proto;
        o->state = s->state;
        for (int k = 0; k < 4; k++)
            o->rip[k] = s->rip[k];
        o->lport = s->lport;
        o->rport = s->rport;
        o->rx_bytes = s->rx_bytes;
        o->tx_bytes = s->tx_bytes;
        int32_t ttl = (int32_t)(s->expires - g_ms);
        o->ttl_ms = ttl > 0 ? (uint32_t)ttl : 0;
    }
    return n;
}

int net_udp_listen_bg(uint16_t port, uint32_t duration_ms)
{
    sock_expire();
    if (!sock_alloc(NET_SOCK_PROTO_UDP, port, g_ms + duration_ms))
        return -1;
    return 0;
}

int net_tcp_echo_bg(uint16_t port, uint32_t duration_ms)
{
    sock_expire();
    if (bg_tcp.active)
        return -1;
    struct net_sock *s = sock_alloc(NET_SOCK_PROTO_TCP, port,
                                    g_ms + duration_ms);
    if (!s)
        return -1;
    memset(&bg_tcp, 0, sizeof bg_tcp);
    bg_tcp.active = 1;
    bg_tcp.port = port;
    bg_tcp.sk = s;
    return 0;
}

static void bg_tcp_input(const uint8_t *ip, uint32_t ihl, uint32_t l4)
{
    if (!bg_tcp.active || l4 < 20u)
        return;
    const uint8_t *t = ip + ihl;
    uint32_t thl = (uint32_t)(t[12] >> 4) * 4u;
    if (thl < 20u || l4 < thl)
        return;
    uint16_t dport = rd16(t + 2);
    if (dport != bg_tcp.port)
        return;
    uint16_t from = rd16(t);
    uint8_t flags = t[13];
    uint32_t seq = rd32(t + 4);
    const uint8_t *data = t + thl;
    uint32_t dlen = l4 - thl;
    struct net_sock *sk = bg_tcp.sk;

    if (flags & TCP_RST) {
        bg_tcp.connected = 0;
        bg_tcp.have_last = 0;
        if (sk) {
            sk->state = NET_SOCK_STATE_LISTEN;
            for (int k = 0; k < 4; k++)
                sk->rip[k] = 0;
            sk->rport = 0;
        }
        return;
    }
    if (flags & TCP_SYN) {
        if (!bg_tcp.connected) {
            ip_cpy(bg_tcp.pip, &ip[12]);
            for (int k = 0; k < 6; k++)
                bg_tcp.pmac[k] = rx_frame[6 + k];
            bg_tcp.pport = from;
            bg_tcp.srv_seq = 0x30000000u + g_ms;
            bg_tcp.cli_next = seq + 1u;
            bg_tcp.connected = 1;
            bg_tcp.have_last = 0;
            if (sk) {
                sk->state = NET_SOCK_STATE_ESTABLISHED;
                ip_cpy(sk->rip, bg_tcp.pip);
                sk->rport = from;
                sk->rx_bytes = sk->tx_bytes = 0;
            }
            tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port, bg_tcp.pport,
                        bg_tcp.srv_seq, bg_tcp.cli_next, TCP_SYN | TCP_ACK,
                        0, 0);
            bg_tcp.srv_seq++;
        }
        return;
    }
    if (!bg_tcp.connected || !ip_eq(&ip[12], bg_tcp.pip) ||
        from != bg_tcp.pport)
        return;

    if (flags & TCP_FIN) {
        if (seq == bg_tcp.cli_next)
            bg_tcp.cli_next += dlen + 1u;
        else if (seq + dlen == bg_tcp.cli_next)
            bg_tcp.cli_next += 1u;
        tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port, bg_tcp.pport,
                    bg_tcp.srv_seq, bg_tcp.cli_next, TCP_ACK, 0, 0);
        tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port, bg_tcp.pport,
                    bg_tcp.srv_seq, bg_tcp.cli_next, TCP_FIN | TCP_ACK,
                    0, 0);
        bg_tcp.srv_seq++;
        bg_tcp.connected = 0;
        bg_tcp.have_last = 0;
        if (sk) {
            sk->state = NET_SOCK_STATE_LISTEN;
            for (int k = 0; k < 4; k++)
                sk->rip[k] = 0;
            sk->rport = 0;
        }
        return;
    }
    if (dlen) {
        if (seq == bg_tcp.cli_next) {
            if (sk)
                sk->rx_bytes += dlen;
            bg_tcp.cli_next += dlen;
            uint32_t off = 0;
            while (off < dlen) {
                uint32_t n = dlen - off > TCP_MSS ? TCP_MSS : dlen - off;
                bg_tcp.last_seq = bg_tcp.srv_seq;
                bg_tcp.last_len = n;
                if (n <= sizeof bg_tcp.last)
                    memcpy(bg_tcp.last, data + off, n);
                bg_tcp.have_last = 1;
                tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port,
                            bg_tcp.pport, bg_tcp.srv_seq, bg_tcp.cli_next,
                            TCP_PSH | TCP_ACK, data + off, n);
                bg_tcp.srv_seq += n;
                if (sk)
                    sk->tx_bytes += n;
                off += n;
            }
        } else {
            tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port, bg_tcp.pport,
                        bg_tcp.srv_seq, bg_tcp.cli_next, TCP_ACK, 0, 0);
        }
        return;
    }
    if (bg_tcp.have_last && (int32_t)(rd32(t + 8) - bg_tcp.srv_seq) < 0)
        tcp_seg_raw(bg_tcp.pmac, bg_tcp.pip, bg_tcp.port, bg_tcp.pport,
                    bg_tcp.last_seq, bg_tcp.cli_next, TCP_PSH | TCP_ACK,
                    bg_tcp.last, bg_tcp.last_len);
}

static void bg_ip_input(const uint8_t *ip, uint32_t ihl, uint32_t l4)
{
    if (ihl < 20u)
        return;
    if (ip[9] == 17u && l4 >= 8u) {
        const uint8_t *u = ip + ihl;
        uint16_t dport = rd16(u + 2);
        for (unsigned i = 0; i < NET_SOCK_MAX; i++) {
            struct net_sock *s = &socks[i];
            if (s->used && s->proto == NET_SOCK_PROTO_UDP &&
                s->state == NET_SOCK_STATE_UDP && s->lport == dport) {
                s->rx_bytes += l4 - 8u;
                ip_cpy(s->rip, &ip[12]);
                s->rport = rd16(u);
                break;
            }
        }
    } else if (ip[9] == 6u) {
        bg_tcp_input(ip, ihl, l4);
    }
}

/* Simplified HTTP/1.0 GET: the connection is closed by the server after
 * the response, so the body is read until FIN. */
struct http_sink_ctx {
    net_tcp_sink sink;
    void *ctx;
    uint8_t head[12];
    uint32_t head_len;
    unsigned status;
};

static void http_sink(const uint8_t *d, uint32_t n, void *v)
{
    struct http_sink_ctx *h = (struct http_sink_ctx *)v;
    for (uint32_t i = 0; i < n && h->head_len < 12u; i++)
        h->head[h->head_len++] = d[i];
    if (h->head_len == 12u && !h->status) {
        /* "HTTP/1.x NNN": the status code is at bytes 9..11 */
        const uint8_t *b = h->head;
        if (b[0] == 'H' && b[1] == 'T' && b[2] == 'T' && b[3] == 'P' &&
            b[4] == '/' && b[8] == ' ' &&
            b[9] >= '0' && b[9] <= '9' && b[10] >= '0' && b[10] <= '9' &&
            b[11] >= '0' && b[11] <= '9')
            h->status = (unsigned)(b[9] - '0') * 100u +
                        (unsigned)(b[10] - '0') * 10u + (unsigned)(b[11] - '0');
    }
    if (h->sink)
        h->sink(d, n, h->ctx);
}

static int http_exchange(const uint8_t server[4], uint16_t port,
                         const char *req, uint32_t rn, net_tcp_sink sink,
                         void *ctx, uint32_t *bytes_out,
                         unsigned *status_out, uint32_t timeout_ms)
{
    struct http_sink_ctx hc;
    hc.sink = sink;
    hc.ctx = ctx;
    hc.head_len = 0;
    hc.status = 0;

    struct net_tcp c;
    int rc = net_tcp_open(&c, server, port, timeout_ms);
    if (rc != 0)
        return rc;                     /* 1 = refused, -1 = no answer */

    int sr = net_tcp_send(&c, http_sink, &hc, req, rn, timeout_ms);
    int rr = 0;
    if (sr == 0)
        rr = net_tcp_recv_all(&c, http_sink, &hc, timeout_ms);
    net_tcp_close(&c, timeout_ms);

    if (bytes_out)
        *bytes_out = c.rx_total;
    if (status_out)
        *status_out = hc.status;

    if (sr != 0)
        return sr == -2 ? 2 : -1;
    if (rr == 0)
        return 0;
    if (rr == 2)
        return 2;
    return -1;
}

static int http_path_ok(const char *path)
{
    if (!path || path[0] != '/')
        return 0;
    for (const char *p = path; *p; p++)
        if ((uint8_t)*p <= 0x20u || (uint8_t)*p >= 0x7Fu)
            return 0;
    return strlen(path) <= 200u;
}

static void http_host(char *host, uint32_t cap, const uint8_t server[4],
                      uint16_t port)
{
    if (port == 80u)
        snprintf(host, cap, "%u.%u.%u.%u",
                 server[0], server[1], server[2], server[3]);
    else
        snprintf(host, cap, "%u.%u.%u.%u:%u",
                 server[0], server[1], server[2], server[3], port);
}

int net_http_get(const uint8_t server[4], uint16_t port, const char *path,
                 net_tcp_sink sink, void *ctx, uint32_t *bytes_out,
                 unsigned *status_out, uint32_t timeout_ms)
{
    char req[320];
    char host[24];

    if (!http_path_ok(path))
        return -3;
    http_host(host, sizeof host, server, port);
    int rn = snprintf(req, sizeof req,
                      "GET %s HTTP/1.0\r\nHost: %s\r\n"
                      "User-Agent: f767-console\r\nConnection: close\r\n\r\n",
                      path, host);
    if (rn <= 0 || (uint32_t)rn >= sizeof req)
        return -3;
    return http_exchange(server, port, req, (uint32_t)rn, sink, ctx,
                         bytes_out, status_out, timeout_ms);
}

int net_http_post(const uint8_t server[4], uint16_t port, const char *path,
                  const void *body, uint32_t blen, net_tcp_sink sink,
                  void *ctx, uint32_t *bytes_out, unsigned *status_out,
                  uint32_t timeout_ms)
{
    char req[1024];
    char host[24];

    if (!http_path_ok(path) || blen > 512u || (blen && !body))
        return -3;
    http_host(host, sizeof host, server, port);
    int rn = snprintf(req, sizeof req,
                      "POST %s HTTP/1.0\r\nHost: %s\r\n"
                      "User-Agent: f767-console\r\n"
                      "Content-Type: text/plain\r\n"
                      "Content-Length: %u\r\nConnection: close\r\n\r\n",
                      path, host, (unsigned)blen);
    if (rn <= 0 || (uint32_t)rn + blen >= sizeof req)
        return -3;
    if (blen)
        memcpy(req + rn, body, blen);
    return http_exchange(server, port, req, (uint32_t)rn + blen, sink, ctx,
                         bytes_out, status_out, timeout_ms);
}

/* ---- UDP throughput test ------------------------------------------- */

/* Route a destination via the gateway when it is not on our subnet. The
   gateway comes from DHCP if a lease was taken, else the first host of the
   subnet is assumed. */
static void next_hop(const uint8_t dst[4], uint8_t hop[4])
{
    int local = 1;
    for (int i = 0; i < 4; i++)
        if ((dst[i] & my_mask[i]) != (my_ip[i] & my_mask[i]))
            local = 0;
    if (local) {
        ip_cpy(hop, dst);
        return;
    }
    if (my_gw[0] | my_gw[1] | my_gw[2] | my_gw[3]) {
        ip_cpy(hop, my_gw);
        return;
    }
    hop[0] = my_ip[0];
    hop[1] = my_ip[1];
    hop[2] = my_ip[2];
    hop[3] = 1;
}

/* Build one IPv4/UDP frame in tx_frame. src may be 0.0.0.0 (DHCP). */
static int udp_frame(const uint8_t dmac[6], const uint8_t src[4],
                     const uint8_t dst[4], uint16_t sport, uint16_t dport,
                     const void *payload, uint32_t len)
{
    static uint16_t ip_id;

    if (len > 1472u)
        return -1;

    uint32_t iplen = 20u + 8u + len;
    uint8_t *f = tx_frame;
    for (int i = 0; i < 6; i++) {
        f[i] = dmac[i];
        f[6 + i] = my_mac[i];
    }
    wr16(f + 12, 0x0800);

    uint8_t *h = f + ETH_HDR;
    h[0] = 0x45;
    h[1] = 0;
    wr16(h + 2, (uint16_t)iplen);
    wr16(h + 4, ++ip_id);
    wr16(h + 6, 0);
    h[8] = 64;
    h[9] = 17;                    /* UDP */
    h[10] = 0;
    h[11] = 0;
    ip_cpy(&h[12], src);
    ip_cpy(&h[16], dst);
    wr16(h + 10, fold(sum16(h, 20u, 0)));

    uint8_t *u = h + 20u;
    wr16(u + 0, sport);
    wr16(u + 2, dport);
    wr16(u + 4, (uint16_t)(8u + len));
    wr16(u + 6, 0);
    memcpy(u + 8, payload, len);

    /* UDP checksum is optional in IPv4, but some resolvers drop datagrams
       without one. Sum the pseudo-header, the UDP header and the payload. */
    uint32_t sum = sum16(&h[12], 8u, 0);          /* src + dst */
    sum += 17u + (uint32_t)(8u + len);
    sum = sum16(u, 8u + len, sum);
    uint16_t ck = fold(sum);
    if (ck == 0)
        ck = 0xFFFFu;
    wr16(u + 6, ck);

    return eth_send(f, ETH_HDR + iplen);
}

int net_udp_send(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                 const void *payload, uint32_t len)
{
    uint8_t hop[4];

    next_hop(ip, hop);
    if (peer_ready(hop, 1000u) != 0)
        return -1;
    return udp_frame(peer_mac, my_ip, ip, sport, dport, payload, len);
}

uint32_t net_udp_count(uint16_t port, uint32_t duration_ms,
                       uint32_t *frames, uint32_t *bytes)
{
    uint32_t nf = 0, nb = 0;
    uint32_t t0 = g_ms;

    while (g_ms - t0 < duration_ms) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t type = rd16(rx_frame + 12);
        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type != 0x0800u)
            continue;

        const uint8_t *ip = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
        if (ihl < 20u || l4 < 8u || !ip_eq(&ip[16], my_ip))
            continue;

        if (ip[9] == 1u && ip[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (ip[9] != 17u || rd16(ip + ihl + 2) != port)
            continue;

        nf++;
        nb += l4 - 8u;
    }

    if (frames) *frames = nf;
    if (bytes) *bytes = nb;
    return g_ms - t0;
}

uint32_t net_udp_listen(uint16_t port, uint32_t duration_ms,
                        net_udp_sink sink, void *ctx)
{
    uint32_t count = 0, t0 = g_ms;

    while (g_ms - t0 < duration_ms) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t type = rd16(rx_frame + 12);
        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type != 0x0800u)
            continue;
        const uint8_t *ip = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
        if (ihl < 20u || l4 < 8u || !ip_eq(&ip[16], my_ip))
            continue;
        if (ip[9] == 1u && ip[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (ip[9] != 17u)
            continue;
        const uint8_t *u = ip + ihl;
        if (rd16(u + 2) != port)
            continue;
        if (sink)
            sink(&ip[12], rd16(u), u + 8u, l4 - 8u, ctx);
        count++;
    }
    return count;
}

/* ---- LLDP sniff ----------------------------------------------------- */

int net_lldp_wait(uint32_t duration_ms, uint8_t *buf, uint32_t maxlen)
{
    uint32_t t0 = g_ms;

    while (g_ms - t0 < duration_ms) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t type = rd16(rx_frame + 12);
        if (type == 0x8100u) {                /* 802.1Q tag */
            if (len < (int)(ETH_HDR + 4u))
                continue;
            type = rd16(rx_frame + 16);
        }
        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type == 0x0800u) {
            const uint8_t *ip = rx_frame + ETH_HDR;
            uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
            if (ihl >= 20u && (uint32_t)len >= ETH_HDR + ihl + 8u &&
                ip_eq(&ip[16], my_ip) && ip[9] == 1u && ip[ihl] == 8u) {
                n_icmp++;
                answer_icmp(rx_frame, (uint32_t)len);
            }
            continue;
        }
        if (type != 0x88CCu)
            continue;

        uint32_t n = (uint32_t)len;
        if (n > maxlen)
            n = maxlen;
        memcpy(buf, rx_frame, n);
        return (int)n;
    }
    return 0;
}

int net_lldp_parse(const uint8_t *f, uint32_t len, struct net_lldp_info *out)
{
    if (!f || !out || len < 14u)
        return -1;
    memset(out, 0, sizeof *out);
    uint32_t off = 14u;
    uint16_t et = rd16(f + 12);
    if (et == 0x8100u) {
        if (len < 18u)
            return -1;
        out->vlan = ((unsigned)(f[14] & 0x0Fu) << 8) | f[15];
        et = rd16(f + 16);
        off = 18u;
    }
    if (et != 0x88CCu)
        return -1;

    while (off + 2u <= len) {
        unsigned h = ((unsigned)f[off] << 8) | f[off + 1u];
        unsigned t = h >> 9;
        unsigned tl = h & 0x1FFu;
        off += 2u;
        if (t == 0u) {
            if (tl != 0u)
                return -1;
            out->end_seen = 1;
            return 0;
        }
        if (off + tl > len)
            return -1;
        const uint8_t *v = f + off;
        switch (t) {
        case 1: out->chassis = v; out->chassis_len = tl; break;
        case 2: out->port = v; out->port_len = tl; break;
        case 3:
            if (tl >= 2u)
                out->ttl = ((unsigned)v[0] << 8) | v[1];
            break;
        case 4: out->port_desc = v; out->port_desc_len = tl; break;
        case 5: out->system = v; out->system_len = tl; break;
        case 6: out->sys_desc = v; out->sys_desc_len = tl; break;
        case 8: out->mgmt = v; out->mgmt_len = tl; break;
        default: break;
        }
        out->tlvs++;
        off += tl;
    }
    return -1;
}

/* ---- ARP scan ------------------------------------------------------- */

static uint32_t ip_word(const uint8_t ip[4])
{
    return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
           ((uint32_t)ip[2] << 8) | ip[3];
}

static void word_ip(uint32_t v, uint8_t ip[4])
{
    ip[0] = (uint8_t)(v >> 24);
    ip[1] = (uint8_t)(v >> 16);
    ip[2] = (uint8_t)(v >> 8);
    ip[3] = (uint8_t)v;
}

int net_arpscan(const uint8_t first[4], unsigned count, uint32_t wait_ms,
                struct net_arp_entry *out, unsigned max)
{
    uint32_t lo = ip_word(first);
    uint32_t hi = lo + count - 1u;
    uint8_t ip[4];

    /* After reset the MAC is off until eth_link_task has forced the PHY
       (up to 5 s). Without this wait every probe below is dropped. */
    uint32_t tw = g_ms;
    while (!eth_tx_ready() && g_ms - tw < 6000u)
        eth_link_task();

    unsigned found = 0;
    uint32_t t0 = g_ms;
    uint32_t next = 0;

    while (g_ms - t0 < wait_ms && found < max) {
        /* Repeat the whole sweep: this PHY goes silent for seconds at a
           time, so a single burst can be lost entirely. */
        if (g_ms - t0 >= next) {
            for (unsigned i = 0; i < count; i++) {
                word_ip(lo + i, ip);
                if (ip_eq(ip, my_ip))
                    continue;
                arp_send_request(ip);
            }
            next += 700u;
        }

        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        if (rd16(rx_frame + 12) != 0x0806u || (uint32_t)len < ETH_HDR + 28u)
            continue;
        const uint8_t *a = rx_frame + ETH_HDR;
        uint16_t op = rd16(a + 6);

        if (op == 1u && ip_eq(&a[24], my_ip)) {   /* someone asks for us */
            n_arp++;
            answer_arp(rx_frame);
            continue;
        }
        if (op != 2u || !ip_eq(&a[24], my_ip))    /* not a reply to us */
            continue;

        uint32_t v = ip_word(&a[14]);
        if (v < lo || v > hi)
            continue;

        unsigned dup = 0;
        for (unsigned k = 0; k < found; k++)
            if (ip_eq(out[k].ip, &a[14]))
                dup = 1;
        if (dup)
            continue;

        ip_cpy(out[found].ip, &a[14]);
        for (int k = 0; k < 6; k++)
            out[found].mac[k] = a[8 + k];
        found++;
    }
    return (int)found;
}

/* ---- Wake-on-LAN ---------------------------------------------------- */

int net_wol(const uint8_t mac[6], const uint8_t dst[4], uint16_t port,
            unsigned count)
{
    uint8_t *f = tx_frame;

    for (int i = 0; i < 6; i++)
        f[i] = 0xFF;
    for (int i = 0; i < 6; i++)
        f[6 + i] = my_mac[i];
    wr16(f + 12, 0x0800);

    uint8_t *h = f + ETH_HDR;
    h[0] = 0x45;
    h[1] = 0;
    wr16(h + 2, 20u + 8u + 102u);
    wr16(h + 4, 0);
    wr16(h + 6, 0);
    h[8] = 64;
    h[9] = 17;
    h[10] = 0;
    h[11] = 0;
    ip_cpy(&h[12], my_ip);
    ip_cpy(&h[16], dst);
    wr16(h + 10, fold(sum16(h, 20u, 0)));

    uint8_t *u = h + 20u;
    wr16(u + 0, 5000);
    wr16(u + 2, port);
    wr16(u + 4, 8u + 102u);
    wr16(u + 6, 0);
    uint8_t *p = u + 8u;
    for (int i = 0; i < 6; i++)
        p[i] = 0xFF;                  /* 6 x 0xFF */
    for (unsigned k = 0; k < 16u; k++)
        for (int i = 0; i < 6; i++)
            p[6u + k * 6u + (unsigned)i] = mac[i];   /* 16 x MAC */

    int sent = 0;
    for (unsigned i = 0; i < count; i++)
        if (eth_send(f, ETH_HDR + 20u + 8u + 102u) == 0)
            sent++;
    return sent;
}

/* ---- DNS ------------------------------------------------------------ */

/* Skip a (possibly compressed) name; returns the offset just past it. */
static uint32_t skip_name(const uint8_t *m, uint32_t n, uint32_t off)
{
    while (off < n) {
        uint8_t b = m[off];
        if (b == 0)
            return off + 1u;
        if ((b & 0xC0u) == 0xC0u)
            return off + 2u;
        off += 1u + b;
    }
    return 0;
}

int net_dns_a(const uint8_t server[4], const char *name, uint8_t out[4],
              uint32_t timeout_ms, uint16_t *id_out, uint16_t dport)
{
    static uint8_t q[512];
    uint32_t n = 0;
    uint16_t id = (uint16_t)(0x1200u | (g_ms & 0xFFu));

    q[n++] = (uint8_t)(id >> 8);
    q[n++] = (uint8_t)id;
    q[n++] = 0x01;                     /* recursion desired */
    q[n++] = 0x00;
    q[n++] = 0; q[n++] = 1;            /* one question */
    for (int i = 0; i < 6; i++)
        q[n++] = 0;                    /* no answers/authority/additional */

    const char *p = name;
    for (;;) {
        unsigned l = 0;
        while (p[l] && p[l] != '.')
            l++;
        if (l == 0 || l > 63u || n + l + 2u > sizeof q)
            return -2;
        q[n++] = (uint8_t)l;
        for (unsigned i = 0; i < l; i++)
            q[n++] = (uint8_t)p[i];
        p += l;
        if (*p != '.')
            break;
        p++;
    }
    q[n++] = 0;
    q[n++] = 0; q[n++] = 1;            /* QTYPE A */
    q[n++] = 0; q[n++] = 1;            /* QCLASS IN */

    int src = net_udp_send(server, 5300u, dport, q, n);
    if (src < 0)
        return -1;

    uint32_t t0 = g_ms;
    while (g_ms - t0 < timeout_ms) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t type = rd16(rx_frame + 12);

        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type != 0x0800u)
            continue;

        const uint8_t *ip = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
        if (ihl < 20u || l4 < 8u)
            continue;
        if (!ip_eq(&ip[16], my_ip))
            continue;

        if (ip[9] == 1u && ip[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (ip[9] != 17u)
            continue;

        const uint8_t *u = ip + ihl;
        if (rd16(u) != dport || rd16(u + 2) != 5300u)
            continue;

        const uint8_t *m = u + 8u;
        uint32_t ml = l4 - 8u;
        if (ml < 12u || rd16(m) != id)
            continue;
        if (!(m[2] & 0x80u) || (m[3] & 0x0Fu) != 0u)
            return -1;                 /* not a response, or an error */
        if (id_out)
            *id_out = id;

        unsigned qd = ((unsigned)m[4] << 8) | m[5];
        unsigned an = ((unsigned)m[6] << 8) | m[7];
        uint32_t off = 12u;
        for (unsigned i = 0; i < qd && off; i++) {
            off = skip_name(m, ml, off);
            if (off)
                off += 4u;
        }
        for (unsigned i = 0; i < an && off && off + 10u <= ml; i++) {
            off = skip_name(m, ml, off);
            if (!off || off + 10u > ml)
                break;
            unsigned at = ((unsigned)m[off] << 8) | m[off + 1u];
            unsigned rl = ((unsigned)m[off + 8u] << 8) | m[off + 9u];
            off += 10u;
            if (off + rl > ml)
                break;
            if (at == 1u && rl == 4u) {
                for (int k = 0; k < 4; k++)
                    out[k] = m[off + (uint32_t)k];
                return 0;
            }
            off += rl;
        }
        return -1;                     /* no A record in the answer */
    }
    return -1;
}

/* ---- SNTP ----------------------------------------------------------- */

int net_sntp(const uint8_t server[4], uint32_t *unix_out, uint32_t *rtt_ms,
             uint32_t timeout_ms)
{
    uint8_t q[48];
    for (int i = 0; i < 48; i++)
        q[i] = 0;
    q[0] = 0x23;                    /* LI 0, VN 4, mode 3 (client) */

    uint32_t t0 = g_ms;
    for (int attempt = 0; attempt < 3; attempt++) {
        if (net_udp_send(server, 5301u, 123u, q, sizeof q) < 0)
            return -1;

        uint32_t deadline = g_ms + timeout_ms;
        while ((int32_t)(deadline - g_ms) > 0) {
            int len = eth_recv(rx_frame, FRAME_MAX);
            if (len < (int)ETH_HDR) {
                eth_link_task();
                continue;
            }
            uint16_t type = rd16(rx_frame + 12);

            if (type == 0x0806u) {
                const uint8_t *a = rx_frame + ETH_HDR;
                if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                    rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                    ip_eq(&a[24], my_ip)) {
                    n_arp++;
                    answer_arp(rx_frame);
                }
                continue;
            }
            if (type != 0x0800u)
                continue;

            const uint8_t *ip = rx_frame + ETH_HDR;
            uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
            uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
            if (ihl < 20u || l4 < 8u)
                continue;
            if (!ip_eq(&ip[16], my_ip))
                continue;

            if (ip[9] == 1u && ip[ihl] == 8u) {
                n_icmp++;
                answer_icmp(rx_frame, (uint32_t)len);
                continue;
            }
            if (ip[9] != 17u)
                continue;

            const uint8_t *u = ip + ihl;
            if (rd16(u) != 123u || rd16(u + 2) != 5301u)
                continue;

            const uint8_t *m = u + 8u;
            uint32_t ml = l4 - 8u;
            if (ml < 48u || (m[0] & 0x07u) != 4u)   /* mode 4 = server */
                continue;

            uint32_t secs = ((uint32_t)m[40] << 24) | ((uint32_t)m[41] << 16)
                            | ((uint32_t)m[42] << 8) | m[43];
            if (secs < 2208988800u)                 /* NTP epoch 1900 */
                continue;
            *unix_out = secs - 2208988800u;
            if (rtt_ms)
                *rtt_ms = g_ms - t0;
            return 0;
        }
    }
    return -1;
}

/* ---- DHCP client ---------------------------------------------------- */

static uint32_t dhcp_payload(uint8_t *m, uint8_t type, const uint8_t req_ip[4],
                             const uint8_t srv[4], uint32_t xid)
{
    for (int i = 0; i < 240; i++)
        m[i] = 0;
    m[0] = 1;                       /* BOOTREQUEST */
    m[1] = 1;                       /* Ethernet */
    m[2] = 6;                       /* MAC length */
    wr32(m + 4, xid);
    wr16(m + 10, 0x8000u);          /* broadcast reply requested */
    for (int i = 0; i < 6; i++)
        m[28 + i] = my_mac[i];
    m[236] = 0x63;                  /* magic cookie */
    m[237] = 0x82;
    m[238] = 0x53;
    m[239] = 0x63;

    uint32_t n = 240;
    m[n++] = 53;                    /* message type */
    m[n++] = 1;
    m[n++] = type;
    if (type == 3u && req_ip) {
        m[n++] = 50;                /* requested address */
        m[n++] = 4;
        for (int i = 0; i < 4; i++)
            m[n++] = req_ip[i];
        if (srv) {
            m[n++] = 54;            /* server identifier */
            m[n++] = 4;
            for (int i = 0; i < 4; i++)
                m[n++] = srv[i];
        }
    }
    if (type == 1u) {
        m[n++] = 55;                /* parameter list */
        m[n++] = 3;
        m[n++] = 1;
        m[n++] = 3;
        m[n++] = 6;
    }
    m[n++] = 255;
    /* REQUEST with options 50 and 54 is 256 bytes; do not narrow to 8 bits */
    return n;
}

/* Find option code in the option area; returns length and sets *val. */
static unsigned dhcp_opt(const uint8_t *m, uint32_t ml, unsigned code,
                         const uint8_t **val)
{
    uint32_t i = 240;
    while (i + 1u < ml) {
        unsigned c = m[i], l = m[i + 1u];
        if (c == 0u) { i++; continue; }
        if (c == 255u)
            break;
        if (i + 2u + l > ml)
            break;
        if (c == code) {
            *val = m + i + 2u;
            return l;
        }
        i += 2u + l;
    }
    return 0;
}

int net_dhcp(struct net_dhcp_lease *L, uint32_t timeout_ms)
{
    static uint8_t p[600];
    static const uint8_t bcast_mac[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    static const uint8_t any[4] = { 0, 0, 0, 0 };
    static const uint8_t bcast_ip[4] = { 255, 255, 255, 255 };
    uint32_t xid = 0x3C000000u | (g_ms & 0xFFFFu);

    for (int i = 0; i < 4; i++) {
        L->ip[i] = 0;
        L->mask[i] = (i == 0 || i == 1 || i == 2) ? 255u : 0u;
        L->gw[i] = 0;
        L->dns[i] = 0;
    }
    L->seconds = 0;

    uint8_t srv[4] = { 0, 0, 0, 0 };
    int have_offer = 0;
    uint32_t t0 = g_ms;

    while (g_ms - t0 < timeout_ms) {
        uint8_t type = have_offer ? 3u : 1u;
        uint32_t n = dhcp_payload(p, type, have_offer ? L->ip : 0,
                                  have_offer ? srv : 0, xid);
        uint8_t bcast2[4];
        for (int i = 0; i < 4; i++)
            bcast2[i] = (uint8_t)((my_ip[i] & my_mask[i]) | ~my_mask[i]);

        if (udp_frame(bcast_mac, any, bcast_ip, 68u, 67u, p, n) < 0)
            return -1;
        /* Some servers (the router on this bench does) answer only to the
           subnet-directed broadcast, not to 255.255.255.255. */
        if (!(bcast2[0] == 255u && bcast2[1] == 255u && bcast2[2] == 255u &&
              bcast2[3] == 255u) && bcast2[0] != 0u)
            udp_frame(bcast_mac, any, bcast2, 68u, 67u, p, n);

        /* Short windows: the link on this board is up in bursts, so keep
           retrying instead of waiting a full second per attempt. */
        uint32_t deadline = g_ms + 300u;
        while ((int32_t)(deadline - g_ms) > 0) {
            int len = eth_recv(rx_frame, FRAME_MAX);
            if (len < (int)ETH_HDR) {
                eth_link_task();
                continue;
            }
            uint16_t et = rd16(rx_frame + 12);
            if (et == 0x0806u) {
                const uint8_t *a = rx_frame + ETH_HDR;
                if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                    rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                    (ip_eq(&a[24], my_ip) ||
                     (have_offer && ip_eq(&a[24], L->ip)))) {
                    /* also answer for the offered address: the server may
                       unicast the ACK and ARP for it first */
                    n_arp++;
                    answer_arp(rx_frame);
                }
                continue;
            }
            if (et != 0x0800u)
                continue;

            const uint8_t *ip = rx_frame + ETH_HDR;
            uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
            uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
            if (ihl < 20u || ip[9] != 17u || l4 < 8u)
                continue;
            const uint8_t *u = ip + ihl;
            if (rd16(u) != 67u || rd16(u + 2) != 68u)
                continue;

            const uint8_t *m = u + 8u;
            uint32_t ml = l4 - 8u;
            if (ml < 240u || m[0] != 2u || rd32(m + 4) != xid)
                continue;

            const uint8_t *v = 0;
            if (dhcp_opt(m, ml, 53, &v) != 1u)
                continue;
            uint8_t mt = v[0];

            if (!have_offer && mt == 2u) {             /* OFFER */
                for (int i = 0; i < 4; i++)
                    L->ip[i] = m[16 + i];
                if (dhcp_opt(m, ml, 54, &v) == 4u)
                    for (int i = 0; i < 4; i++)
                        srv[i] = v[i];
                have_offer = 1;
                break;
            }
            if (have_offer && mt == 5u) {              /* ACK */
                for (int i = 0; i < 4; i++)
                    L->ip[i] = m[16 + i];
                if (dhcp_opt(m, ml, 1, &v) == 4u)
                    for (int i = 0; i < 4; i++)
                        L->mask[i] = v[i];
                if (dhcp_opt(m, ml, 3, &v) >= 4u)
                    for (int i = 0; i < 4; i++)
                        L->gw[i] = v[i];
                if (dhcp_opt(m, ml, 6, &v) >= 4u)
                    for (int i = 0; i < 4; i++)
                        L->dns[i] = v[i];
                if (dhcp_opt(m, ml, 51, &v) == 4u)
                    L->seconds = rd32(v);
                return 0;
            }
            if (have_offer && mt == 6u)                /* NAK */
                return -2;
        }
    }
    return have_offer ? -3 : -1;
}

/* ---- TFTP client ---------------------------------------------------- */

#define TFTP_LOCAL_PORT 5302u
#define TFTP_BLOCK      512u
#define TFTP_TIMEOUT_MS 2000u
#define TFTP_RETRIES    5u

/* Wait until deadline for a UDP datagram addressed to local_port, sent by
 * server. from_port 0 accepts any source port (the server's transfer id is
 * only known after its first reply); otherwise the source port must match.
 * On success *payload points into rx_frame; it stays valid until the next
 * eth_recv, and sending does not disturb it (separate tx buffer). */
static int tftp_recv(const uint8_t server[4], uint16_t local_port,
                     uint16_t from_port, uint32_t deadline,
                     const uint8_t **payload, uint32_t *plen,
                     uint16_t *sport_out)
{
    while ((int32_t)(deadline - g_ms) > 0) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR) {
            eth_link_task();
            continue;
        }
        uint16_t type = rd16(rx_frame + 12);

        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u &&
                ip_eq(&a[24], my_ip)) {
                n_arp++;
                answer_arp(rx_frame);
            }
            continue;
        }
        if (type != 0x0800u)
            continue;

        const uint8_t *ip = rx_frame + ETH_HDR;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
        uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
        if (ihl < 20u || l4 < 8u)
            continue;
        if (!ip_eq(&ip[16], my_ip) || !ip_eq(&ip[12], server))
            continue;

        if (ip[9] == 1u && ip[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (ip[9] != 17u)
            continue;

        const uint8_t *u = ip + ihl;
        if (rd16(u + 2) != local_port)
            continue;
        if (from_port && rd16(u) != from_port)
            continue;

        *payload = u + 8u;
        *plen = l4 - 8u;
        *sport_out = rd16(u);
        return 0;
    }
    return -1;
}

/* Parse an ERROR packet into err_code/err_msg (either may be 0). */
static int tftp_server_error(const uint8_t *p, uint32_t plen,
                             uint16_t *err_code, char *err_msg, uint32_t err_cap)
{
    if (plen >= 4u) {
        if (err_code)
            *err_code = rd16(p + 2);
        if (err_msg && err_cap) {
            uint32_t i = 0;
            while (4u + i < plen && p[4 + i] && i + 1u < err_cap) {
                err_msg[i] = (char)p[4 + i];
                i++;
            }
            err_msg[i] = 0;
        }
    }
    return -2;
}

/* RRQ (opcode 1) or WRQ (opcode 2) packet: opcode, filename\0, "octet"\0.
 * Returns the packet length, or 0 when it does not fit in cap. */
static uint32_t tftp_request(uint8_t *m, uint32_t cap, uint16_t opcode,
                             const char *filename)
{
    uint32_t n = 0;
    wr16(m + n, opcode);
    n += 2;
    while (*filename) {
        if (n + 9u > cap)          /* filename byte + "octet\0" + final \0 */
            return 0;
        m[n++] = (uint8_t)*filename++;
    }
    m[n++] = 0;
    const char *mode = "octet";
    for (int i = 0; mode[i]; i++)
        m[n++] = (uint8_t)mode[i];
    m[n++] = 0;
    return n;
}

static int tftp_send_ack(const uint8_t server[4], uint16_t tid, uint16_t block)
{
    uint8_t p[4];
    wr16(p, 4u);
    wr16(p + 2, block);
    return net_udp_send(server, TFTP_LOCAL_PORT, tid, p, sizeof p);
}

/* Wait for ACK(block) from the server's transfer port. *tid == 0 learns it
 * from this ACK. 0 = acked, -1 = timeout, -2 = server ERROR. */
static int tftp_wait_ack(const uint8_t server[4], uint16_t *tid, uint16_t block,
                         uint32_t deadline, uint16_t *err_code,
                         char *err_msg, uint32_t err_cap)
{
    for (;;) {
        const uint8_t *p;
        uint32_t plen;
        uint16_t sport;
        if (tftp_recv(server, TFTP_LOCAL_PORT, *tid, deadline,
                      &p, &plen, &sport) < 0)
            return -1;
        if (plen < 2u)
            continue;
        uint16_t op = rd16(p);
        if (op == 5u)
            return tftp_server_error(p, plen, err_code, err_msg, err_cap);
        if (op == 4u && plen >= 4u && rd16(p + 2) == block) {
            if (!*tid)
                *tid = sport;
            return 0;
        }
        /* ACK for another block: a late duplicate, keep waiting. */
    }
}

int net_tftp_get(const uint8_t server[4], const char *filename, uint16_t dport,
                 void (*sink)(const uint8_t *data, uint32_t len, void *ctx),
                 void *ctx, uint32_t *bytes_out,
                 uint16_t *err_code, char *err_msg, uint32_t err_cap)
{
    uint8_t req[160];
    uint32_t req_len = tftp_request(req, sizeof req, 1u, filename);
    if (!req_len || !sink)
        return -3;
    if (bytes_out)
        *bytes_out = 0;
    if (err_code)
        *err_code = 0;
    if (err_msg && err_cap)
        err_msg[0] = 0;

    uint16_t tid = 0;            /* server transfer port, from DATA 1 */
    uint16_t expect = 1;
    uint16_t ack_block = 0;
    int have_ack = 0;            /* 0: RRQ outstanding, 1: ACK outstanding */
    int last_was_final = 0;
    uint32_t total = 0;
    unsigned timeouts = 0;

    for (;;) {
        int rc;
        if (have_ack)
            rc = tftp_send_ack(server, tid, ack_block);
        else
            rc = net_udp_send(server, TFTP_LOCAL_PORT, dport, req, req_len);
        if (rc < 0 && ++timeouts > TFTP_RETRIES)
            return -1;

        uint32_t deadline = g_ms + TFTP_TIMEOUT_MS;
        int timed_out = 1;
        while ((int32_t)(deadline - g_ms) > 0) {
            const uint8_t *p;
            uint32_t plen;
            uint16_t sport;
            if (tftp_recv(server, TFTP_LOCAL_PORT, tid, deadline,
                          &p, &plen, &sport) < 0)
                break;
            if (plen < 2u)
                continue;
            uint16_t op = rd16(p);
            if (op == 5u)
                return tftp_server_error(p, plen, err_code, err_msg, err_cap);
            if (op != 3u || plen < 4u || plen - 4u > TFTP_BLOCK)
                continue;

            uint16_t block = rd16(p + 2);
            if (!tid)
                tid = sport;
            if (block == expect) {
                uint32_t data_len = plen - 4u;
                sink(p + 4, data_len, ctx);
                total += data_len;
                ack_block = block;
                have_ack = 1;
                last_was_final = data_len < TFTP_BLOCK;
                expect = (uint16_t)(expect + 1u);
                timeouts = 0;
                timed_out = 0;
                break;
            }
            if (block == (uint16_t)(expect - 1u)) {
                /* Retransmitted DATA (our ACK was lost): ACK it again,
                   but do not deliver the payload twice. */
                ack_block = block;
                have_ack = 1;
                timed_out = 0;
                break;
            }
            /* Any other block number: not ours to act on, keep waiting. */
        }

        if (timed_out) {
            if (++timeouts > TFTP_RETRIES) {
                if (bytes_out)
                    *bytes_out = total;
                return -1;
            }
            continue;            /* resend the RRQ or the last ACK */
        }
        if (last_was_final) {
            (void)tftp_send_ack(server, tid, ack_block);
            if (bytes_out)
                *bytes_out = total;
            return 0;
        }
    }
}

int net_tftp_put(const uint8_t server[4], const char *filename, uint16_t dport,
                 const uint8_t *src, uint32_t len, uint32_t *bytes_out,
                 uint16_t *err_code, char *err_msg, uint32_t err_cap)
{
    uint8_t req[160];
    uint32_t req_len = tftp_request(req, sizeof req, 2u, filename);
    if (!req_len || (len && !src))
        return -3;
    if (bytes_out)
        *bytes_out = 0;
    if (err_code)
        *err_code = 0;
    if (err_msg && err_cap)
        err_msg[0] = 0;

    uint16_t tid = 0;
    unsigned timeouts = 0;

    /* WRQ, then wait for ACK 0, which also teaches us the transfer port. */
    for (;;) {
        (void)net_udp_send(server, TFTP_LOCAL_PORT, dport, req, req_len);
        int rc = tftp_wait_ack(server, &tid, 0u, g_ms + TFTP_TIMEOUT_MS,
                               err_code, err_msg, err_cap);
        if (rc == 0)
            break;
        if (rc == -2)
            return -2;
        if (++timeouts > TFTP_RETRIES)
            return -1;
    }

    uint32_t off = 0;
    uint16_t block = 1;
    for (;;) {
        uint32_t chunk = len - off > TFTP_BLOCK ? TFTP_BLOCK : len - off;
        uint8_t pkt[4 + TFTP_BLOCK];
        wr16(pkt, 3u);
        wr16(pkt + 2, block);
        if (chunk)
            memcpy(pkt + 4, src + off, chunk);

        timeouts = 0;
        for (;;) {
            (void)net_udp_send(server, TFTP_LOCAL_PORT, tid, pkt, 4u + chunk);
            int rc = tftp_wait_ack(server, &tid, block,
                                   g_ms + TFTP_TIMEOUT_MS,
                                   err_code, err_msg, err_cap);
            if (rc == 0)
                break;
            if (rc == -2) {
                if (bytes_out)
                    *bytes_out = off;
                return -2;
            }
            if (++timeouts > TFTP_RETRIES) {
                if (bytes_out)
                    *bytes_out = off;
                return -1;
            }
        }

        off += chunk;
        if (chunk < TFTP_BLOCK) {
            if (bytes_out)
                *bytes_out = off;
            return 0;
        }
        block = (uint16_t)(block + 1u);
    }
}

void net_poll(void)
{
    sock_expire();
    for (int budget = 0; budget < 8; budget++) {
        int len = eth_recv(rx_frame, FRAME_MAX);
        if (len < (int)ETH_HDR)
            return;

        uint16_t type = rd16(rx_frame + 12);

        if (type == 0x0806u) {
            const uint8_t *a = rx_frame + ETH_HDR;
            int for_us = 1;
            for (int i = 0; i < 4; i++)
                if (a[24 + i] != my_ip[i]) /* TPA is at payload offset 24 */
                    for_us = 0;
            if ((uint32_t)len >= ETH_HDR + 28u && rd16(a) == 1u &&
                rd16(a + 2) == 0x0800u && rd16(a + 6) == 1u && for_us) {
                n_arp++;
                answer_arp(rx_frame);
            } else {
                n_other++;
            }
        } else if (type == 0x0800u) {
            const uint8_t *ip = rx_frame + ETH_HDR;
            uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
            uint32_t l4 = ip_payload_len(ip, (uint32_t)len - ETH_HDR);
            int ours = 1;
            for (int i = 0; i < 4; i++)
                if (ip[16 + i] != my_ip[i])
                    ours = 0;
            if (ours && ihl >= 20u && l4 >= 8u &&
                ip[9] == 1u && ip[ihl] == 8u) {
                n_icmp++;
                answer_icmp(rx_frame, (uint32_t)len);
            } else {
                if (ours && ihl >= 20u && l4 >= 8u)
                    bg_ip_input(ip, ihl, l4);
                n_other++;
            }
        } else {
            n_other++;
        }
    }
}
