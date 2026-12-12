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

static uint8_t peer_mac[6];
static uint8_t peer_ip[4];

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

static int peer_ready(const uint8_t ip[4], uint32_t timeout_ms)
{
    static int have_peer;

    if (have_peer && ip_eq(peer_ip, ip))
        return 0;
    if (arp_lookup(ip, timeout_ms) != 0)
        return -1;
    ip_cpy(peer_ip, ip);
    have_peer = 1;
    return 0;
}

int net_ping(const uint8_t ip[4], uint16_t seq, uint32_t timeout_ms,
             uint32_t *rtt_ms)
{
    static const uint8_t payload[32] = { "0123456789abcdefghijklmnopqrstuv" };

    if (peer_ready(ip, timeout_ms) != 0)
        return -1;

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
    ip_h[8] = 64;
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

    uint32_t t0 = g_ms;
    if (eth_send(f, ETH_HDR + iplen) < 0)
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

static int tcp_send(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                    uint32_t seq, uint32_t ack, uint8_t flags)
{
    const uint32_t iplen = 20u + 20u;
    uint8_t *f = tx_frame;

    for (int i = 0; i < 6; i++) {
        f[i] = peer_mac[i];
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
    wr16(t + 16, tcp_csum(t, 20u, my_ip, ip));

    return eth_send(f, ETH_HDR + iplen);
}

int net_tcping(const uint8_t ip[4], uint16_t port, uint32_t timeout_ms,
               uint32_t *rtt_ms)
{
    static uint16_t next_sport = 41000u;

    if (peer_ready(ip, timeout_ms) != 0)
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
        if ((flags & 0x12u) == 0x12u) {          /* SYN-ACK: open */
            /* close our side immediately: RST|ACK, no state is kept */
            tcp_send(ip, sport, port, isn + 1u, rd16(t + 4) * 65536u
                     + rd16(t + 6) + 1u, 0x14);
            return 0;
        }
    }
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
        if (ihl < 20u || (uint32_t)len < ETH_HDR + ihl + 8u ||
            !ip_eq(&ip[16], my_ip))
            continue;

        if (ip[9] == 1u && ip[ihl] == 8u) {
            n_icmp++;
            answer_icmp(rx_frame, (uint32_t)len);
            continue;
        }
        if (ip[9] != 17u || rd16(ip + ihl + 2) != port)
            continue;

        nf++;
        nb += (uint32_t)(len - ETH_HDR - ihl - 8u);
    }

    if (frames) *frames = nf;
    if (bytes) *bytes = nb;
    return g_ms - t0;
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
        if (ihl < 20u || (uint32_t)len < ETH_HDR + ihl + 8u)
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
        uint32_t ml = (uint32_t)len - ETH_HDR - ihl - 8u;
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
            if (ihl < 20u || (uint32_t)len < ETH_HDR + ihl + 8u)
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
            uint32_t ml = (uint32_t)len - ETH_HDR - ihl - 8u;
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

static uint8_t dhcp_payload(uint8_t *m, uint8_t type, const uint8_t req_ip[4],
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
    return (uint8_t)n;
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
            if (ihl < 20u || ip[9] != 17u ||
                (uint32_t)len < ETH_HDR + ihl + 8u)
                continue;
            const uint8_t *u = ip + ihl;
            if (rd16(u) != 67u || rd16(u + 2) != 68u)
                continue;

            const uint8_t *m = u + 8u;
            uint32_t ml = (uint32_t)len - ETH_HDR - ihl - 8u;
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

void net_poll(void)
{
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
            int ours = 1;
            for (int i = 0; i < 4; i++)
                if (ip[16 + i] != my_ip[i])
                    ours = 0;
            if (ours && ihl >= 20u && (uint32_t)len >= ETH_HDR + ihl + 8u &&
                ip[9] == 1u && ip[ihl] == 8u) {
                n_icmp++;
                answer_icmp(rx_frame, (uint32_t)len);
            } else {
                n_other++;
            }
        } else {
            n_other++;
        }
    }
}
