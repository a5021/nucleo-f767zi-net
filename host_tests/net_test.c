/* Host simulation for the older network commands and the shared paths they
 * use: net_ping, net_tcping, net_arpscan, net_wol, net_udp_send with
 * routing (next_hop), and net_udp_count. The eth_* stubs below are a
 * virtual wire: every transmitted frame is captured for inspection and
 * checksum checks, and the stubs answer ARP requests, ICMP echo requests
 * and TCP SYNs according to per-test configuration. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "net.h"
#include "eth.h"
#include "bsp.h"
#include "csum_check.h"

volatile uint32_t g_ms;
int eth_link_auto = 1;
int eth_flapfix;
static unsigned bad_csum;

static const uint8_t board_mac[6] = { 0x02, 0x80, 0xE1, 0xF7, 0x67, 0x01 };
static const uint8_t peer_ip[4] = { 192, 168, 1, 7 };
static const uint8_t peer_mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
/* net.c keeps one cached ARP peer, so every test that expects an ARP
 * exchange uses its own address. */
static const uint8_t ip_ping1[4] = { 192, 168, 1, 7 };
static const uint8_t ip_ping2[4] = { 192, 168, 1, 8 };
static const uint8_t ip_ping3[4] = { 192, 168, 1, 9 };
static const uint8_t ip_noarp[4] = { 192, 168, 1, 21 };
static const uint8_t ip_tcp1[4] = { 192, 168, 1, 30 };
static const uint8_t ip_tcp2[4] = { 192, 168, 1, 31 };
static const uint8_t ip_tcp3[4] = { 192, 168, 1, 32 };
static const uint8_t ip_tcp4[4] = { 192, 168, 1, 33 };
static const uint8_t ip_udp1[4] = { 192, 168, 1, 40 };
static const uint8_t ip_udp_noarp[4] = { 192, 168, 1, 41 };
static const uint8_t gw_ip[4] = { 192, 168, 1, 1 };
static const uint8_t gw_mac[6] = { 0x00, 0x31, 0x92, 0x79, 0x8E, 0x9A };

void eth_get_mac(uint8_t out[6]) { memcpy(out, board_mac, 6); }
int eth_tx_ready(void) { return 1; }
void eth_link_task(void) { }

/* ---- tiny byte helpers --------------------------------------------- */
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | p[3];
}
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static uint32_t raw_sum(const uint8_t *p, uint32_t n, uint32_t s)
{
    while (n > 1u) {
        s += get16(p);
        p += 2;
        n -= 2;
    }
    if (n)
        s += (uint32_t)p[0] << 8;
    return s;
}
static uint16_t fold_sum(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xFFFFu) + (s >> 16);
    return (uint16_t)s;
}
static int ip_sum_ok(const uint8_t *ip)
{
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    return fold_sum(raw_sum(ip, ihl, 0)) == 0xFFFFu;
}
static int udp_sum_ok(const uint8_t *ip)
{
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    uint16_t ulen = get16(ip + ihl + 4);
    uint32_t s = raw_sum(ip + 12, 8u, 0) + 17u + ulen;
    s = raw_sum(ip + ihl, ulen, s);
    return fold_sum(s) == 0xFFFFu;
}
static int tcp_sum_ok(const uint8_t *ip)
{
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    uint32_t tlen = get16(ip + 2) - ihl;
    uint32_t s = raw_sum(ip + 12, 8u, 0) + 6u + tlen;
    s = raw_sum(ip + ihl, tlen, s);
    return fold_sum(s) == 0xFFFFu;
}

/* ---- sent-frame capture -------------------------------------------- */
#define MAX_SENT 128
static uint8_t sent_buf[MAX_SENT][1600];
static uint32_t sent_len[MAX_SENT];
static unsigned sent_n;

/* ---- receive queue -------------------------------------------------- */
static uint8_t rxq[64][1600];
static uint32_t rxq_len[64];
static unsigned rx_head, rx_tail;

static void enqueue(const uint8_t *f, uint32_t len)
{
    /* Ethernet pads short frames to 60 bytes; keep that on the virtual wire
       so the receive paths must use the IPv4 total length, not frame len. */
    uint8_t tmp[1600];
    memcpy(tmp, f, len);
    if (len < 60u) {
        memset(tmp + len, 0, 60u - len);
        len = 60u;
    }
    memcpy(rxq[rx_tail % 64], tmp, len);
    rxq_len[rx_tail % 64] = len;
    rx_tail++;
}

/* ---- hosts known to the virtual link -------------------------------- */
struct host {
    uint8_t ip[4];
    uint8_t mac[6];
    int no_arp;       /* does not answer ARP */
    int dup_arp;      /* sends its ARP reply twice */
};
static struct host hosts[8];
static unsigned n_hosts;
static unsigned arp_req_count;
static uint8_t arp_req_last[4];

static struct host *find_host(const uint8_t ip[4])
{
    for (unsigned i = 0; i < n_hosts; i++)
        if (memcmp(hosts[i].ip, ip, 4) == 0)
            return &hosts[i];
    return 0;
}

static void add_host(const uint8_t ip[4], const uint8_t mac[6])
{
    struct host *h = &hosts[n_hosts++];
    memcpy(h->ip, ip, 4);
    memcpy(h->mac, mac, 6);
    h->no_arp = 0;
    h->dup_arp = 0;
}

/* ---- frame builders -------------------------------------------------- */
static void queue_eth(uint16_t type, const uint8_t dmac[6], const uint8_t smac[6],
                      const uint8_t *payload, uint32_t plen)
{
    uint8_t f[1600];
    memcpy(f, dmac, 6);
    memcpy(f + 6, smac, 6);
    put16(f + 12, type);
    memcpy(f + 14, payload, plen);
    enqueue(f, 14u + plen);
}

static void queue_arp_reply(const struct host *h)
{
    uint8_t a[28];
    memset(a, 0, sizeof a);
    put16(a + 0, 1);
    put16(a + 2, 0x0800);
    a[4] = 6; a[5] = 4;
    put16(a + 6, 2);
    memcpy(a + 8, h->mac, 6);
    memcpy(a + 14, h->ip, 4);
    memcpy(a + 18, board_mac, 6);
    memcpy(a + 24, net_ip(), 4);
    queue_eth(0x0806, board_mac, h->mac, a, sizeof a);
    if (h->dup_arp)
        queue_eth(0x0806, board_mac, h->mac, a, sizeof a);
}

static void queue_udp(const uint8_t sip[4], const uint8_t smac[6],
                      uint16_t sport, uint16_t dport,
                      const uint8_t *data, uint32_t dlen)
{
    uint8_t f[1600];
    memset(f, 0, 14 + 20 + 8);
    memcpy(f, board_mac, 6);
    memcpy(f + 6, smac, 6);
    put16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 8 + dlen));
    ip[8] = 64;
    ip[9] = 17;
    memcpy(ip + 12, sip, 4);
    memcpy(ip + 16, net_ip(), 4);
    uint8_t *u = ip + 20;
    put16(u, sport);
    put16(u + 2, dport);
    put16(u + 4, (uint16_t)(8 + dlen));
    memcpy(u + 8, data, dlen);
    enqueue(f, 14 + 20 + 8 + dlen);
}

/* ---- responders ------------------------------------------------------ */
static int icmp_reply_on;
static int ping_drop_first;
static int ping_noise;          /* extra reply with a wrong seq, once */
static int tcp_port;
static int tcp_noise;           /* bogus SYN-ACK count */
static int tcp_noise_only;

enum { TCP_SILENT, TCP_OPEN, TCP_REFUSED };
static int tcp_mode = TCP_OPEN;

static void respond_icmp(const uint8_t *f, uint32_t len)
{
    if (!icmp_reply_on)
        return;
    if (ping_drop_first > 0) {
        ping_drop_first--;
        return;
    }
    const uint8_t *ip = f + 14;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    uint32_t iplen = get16(ip + 2);
    if (14 + iplen > len)
        return;
    uint8_t tmp[1600];
    memcpy(tmp, f, 14 + iplen);
    memcpy(tmp, f + 6, 6);          /* dst = our MAC */
    memcpy(tmp + 6, f, 6);          /* src = sender MAC */
    uint8_t *rip = tmp + 14;
    memcpy(rip + 12, ip + 16, 4);
    memcpy(rip + 16, ip + 12, 4);
    put16(rip + 10, 0);
    put16(rip + 10, (uint16_t)~fold_sum(raw_sum(rip, ihl, 0)));
    uint8_t *ic = rip + ihl;
    ic[0] = 0;                      /* echo reply */
    ic[1] = 0;

    if (ping_noise > 0) {
        ping_noise--;
        uint8_t noise[1600];
        memcpy(noise, tmp, 14 + iplen);
        uint8_t *nic = noise + 14 + ihl;
        put16(nic + 6, (uint16_t)(get16(nic + 6) + 100u));
        put16(nic + 2, 0);
        put16(nic + 2, (uint16_t)~fold_sum(raw_sum(nic, iplen - ihl, 0)));
        enqueue(noise, 14 + iplen);
    }

    put16(ic + 2, 0);
    put16(ic + 2, (uint16_t)~fold_sum(raw_sum(ic, iplen - ihl, 0)));
    enqueue(tmp, 14 + iplen);
}

static void queue_tcp_seg(const uint8_t sip[4], const uint8_t smac[6],
                          uint16_t sport, uint16_t dport,
                          uint32_t seq, uint32_t ack, uint8_t flags)
{
    uint8_t f[64];
    memset(f, 0, 14 + 20 + 20);
    memcpy(f, board_mac, 6);
    memcpy(f + 6, smac, 6);
    put16(f + 12, 0x0800);
    uint8_t *ip = f + 14;
    ip[0] = 0x45;
    put16(ip + 2, 40);
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip + 12, sip, 4);
    memcpy(ip + 16, net_ip(), 4);
    uint8_t *t = ip + 20;
    put16(t, sport);
    put16(t + 2, dport);
    put32(t + 4, seq);
    put32(t + 8, ack);
    t[12] = 5 << 4;
    t[13] = flags;
    put16(t + 14, 4096);
    enqueue(f, 14 + 40);
}

static void respond_tcp(const uint8_t *f)
{
    const uint8_t *ip = f + 14;
    const uint8_t *t = ip + 20;
    if (tcp_mode == TCP_SILENT)
        return;
    uint16_t cli_port = get16(t);
    uint16_t srv_port = get16(t + 2);
    uint32_t cli_seq = get32(t + 4);
    if (tcp_mode == TCP_REFUSED) {
        queue_tcp_seg(ip + 16, f, srv_port, cli_port, 0, cli_seq + 1u, 0x14);
        return;
    }
    if (tcp_noise > 0) {
        tcp_noise--;
        queue_tcp_seg(ip + 16, f, srv_port, cli_port, 7000, cli_seq + 2u, 0x12);
        if (tcp_noise_only)
            return;
    }
    queue_tcp_seg(ip + 16, f, srv_port, cli_port, 7000, cli_seq + 1u, 0x12);
}

static int dns_mode = -1;       /* -1 off, 0 CNAME+A, 1 no A, 2 wrong id */
static int dhcp_mode = -1;      /* -1 off, 0 OFFER/ACK, 1 NAK, 2 silent */
static const uint8_t dhcp_leased[4] = { 192, 168, 64, 203 };
static const uint8_t dhcp_gw[4] = { 192, 168, 64, 1 };

static void respond_dns(const uint8_t *f, uint32_t len)
{
    if (dns_mode < 0)
        return;
    const uint8_t *ip = f + 14;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    if (14u + ihl + 8u > len)
        return;
    const uint8_t *q = ip + ihl + 8u;
    uint32_t qlen = get16(ip + 2) - ihl - 8u;
    if (qlen < 12u)
        return;

    uint32_t off = 12;
    while (off < qlen) {
        uint8_t b = q[off];
        if (b == 0) { off++; break; }
        if (b & 0xC0u)
            return;
        off += 1u + b;
    }
    if (off + 4u > qlen)
        return;
    off += 4u;

    uint8_t r[512];
    memset(r, 0, sizeof r);
    put16(r + 0, get16(q));
    if (dns_mode == 2)
        r[0] ^= 0x40u;
    r[2] = 0x81; r[3] = 0x80;
    put16(r + 4, 1);
    put16(r + 6, dns_mode == 1 ? 1u : 2u);
    memcpy(r + 12, q + 12, off - 12);
    uint32_t n = 12 + (off - 12);

    /* answer 1: CNAME (name pointer to the question, content "cdn") */
    put16(r + n, 0xC00Cu); n += 2;
    put16(r + n, 5); n += 2;
    put16(r + n, 1); n += 2;
    put32(r + n, 60); n += 4;
    put16(r + n, 5); n += 2;
    r[n++] = 3; r[n++] = 'c'; r[n++] = 'd'; r[n++] = 'n'; r[n++] = 0;

    if (dns_mode == 0) {
        /* answer 2: A record 9.8.7.6 */
        put16(r + n, 0xC00Cu); n += 2;
        put16(r + n, 1); n += 2;
        put16(r + n, 1); n += 2;
        put32(r + n, 60); n += 4;
        put16(r + n, 4); n += 2;
        r[n++] = 9; r[n++] = 8; r[n++] = 7; r[n++] = 6;
    }
    queue_udp(ip + 16, f, 53, 5300, r, n);
}

static void respond_dhcp(const uint8_t *f, uint32_t len)
{
    if (dhcp_mode < 0 || dhcp_mode == 2)
        return;
    const uint8_t *ip = f + 14;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    if (14u + ihl + 8u + 244u > len)
        return;
    const uint8_t *q = ip + ihl + 8u;
    uint32_t qlen = get16(ip + 2) - ihl - 8u;
    if (q[0] != 1u)
        return;

    uint8_t mt = 0;
    for (uint32_t i = 240; i + 2u < qlen; ) {
        uint8_t c = q[i], l = q[i + 1];
        if (c == 255)
            break;
        if (c == 0) { i++; continue; }
        if (c == 53 && l == 1)
            mt = q[i + 2];
        i += 2u + l;
    }
    uint8_t rtype;
    if (mt == 1)
        rtype = 2;                 /* OFFER */
    else if (mt == 3)
        rtype = dhcp_mode == 1 ? 6 : 5;   /* ACK or NAK */
    else
        return;

    uint8_t r[320];
    memset(r, 0, sizeof r);
    r[0] = 2; r[1] = 1; r[2] = 6;
    memcpy(r + 4, q + 4, 4);
    memcpy(r + 10, q + 10, 2);
    if (rtype != 6)
        memcpy(r + 16, dhcp_leased, 4);
    memcpy(r + 28, q + 28, 6);
    r[236] = 0x63; r[237] = 0x82; r[238] = 0x53; r[239] = 0x63;
    uint32_t n = 240;
    r[n++] = 53; r[n++] = 1; r[n++] = rtype;
    r[n++] = 54; r[n++] = 4; memcpy(r + n, dhcp_gw, 4); n += 4;
    if (rtype != 6) {
        r[n++] = 1; r[n++] = 4; r[n++] = 255; r[n++] = 255;
        r[n++] = 255; r[n++] = 0;
        r[n++] = 3; r[n++] = 4; memcpy(r + n, dhcp_gw, 4); n += 4;
        r[n++] = 6; r[n++] = 4; memcpy(r + n, dhcp_gw, 4); n += 4;
        r[n++] = 51; r[n++] = 4;
        r[n++] = 0; r[n++] = 0; r[n++] = 0x0E; r[n++] = 0x10;  /* 3600 */
    }
    r[n++] = 255;
    queue_udp(dhcp_gw, peer_mac, 67, 68, r, n);
}

int eth_send(const void *frame, uint32_t len)
{
    if (!tc_frame_csum_ok((const uint8_t *)frame, len))
        bad_csum++;
    const uint8_t *f = (const uint8_t *)frame;
    if (sent_n < MAX_SENT) {
        memcpy(sent_buf[sent_n], f, len);
        sent_len[sent_n] = len;
        sent_n++;
    }
    uint16_t type = get16(f + 12);
    if (type == 0x0806u) {
        const uint8_t *a = f + 14;
        if (get16(a + 6) == 1u) {
            arp_req_count++;
            memcpy(arp_req_last, a + 24, 4);
            struct host *h = find_host(a + 24);
            if (h && !h->no_arp)
                queue_arp_reply(h);
        }
        return 0;
    }
    if (type != 0x0800u)
        return 0;
    const uint8_t *ip = f + 14;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    if (ip[9] == 17u && 14u + ihl + 8u <= len) {
        const uint8_t *u = ip + ihl;
        if (get16(u + 2) == 53u)
            respond_dns(f, len);
        else if (get16(u + 2) == 67u)
            respond_dhcp(f, len);
    } else if (ip[9] == 1u && ip[20] == 8u)
        respond_icmp(f, len);
    else if (ip[9] == 6u && (ip[33] & 0x02u) && get16(ip + 22) == (uint16_t)tcp_port)
        respond_tcp(f);
    return 0;
}

int eth_recv(void *frame, uint32_t maxlen)
{
    if (rx_head < rx_tail) {
        uint32_t len = rxq_len[rx_head % 64];
        if (len > maxlen)
            len = maxlen;
        memcpy(frame, rxq[rx_head % 64], len);
        rx_head++;
        return (int)len;
    }
    g_ms += 5;
    return -1;
}

/* ---- test scaffolding ---------------------------------------------- */
static int failures;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __func__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        failures++; \
    } \
} while (0)

static void sim_reset(void)
{
    static const uint8_t ip[4] = { 192, 168, 1, 50 };
    static const uint8_t mask[4] = { 255, 255, 255, 0 };
    static const uint8_t zero[4] = { 0, 0, 0, 0 };

    sent_n = 0;
    rx_head = rx_tail = 0;
    n_hosts = 0;
    arp_req_count = 0;
    memset(arp_req_last, 0, 4);
    icmp_reply_on = 0;
    ping_drop_first = 0;
    ping_noise = 0;
    tcp_port = 0;
    tcp_noise = 0;
    tcp_noise_only = 0;
    tcp_mode = TCP_OPEN;
    dns_mode = -1;
    dhcp_mode = -1;
    g_ms = 0;
    net_init();
    net_set_ip(ip);
    net_set_mask(mask);
    net_set_gateway(zero);
}

int main(void)
{
    uint32_t rtt, nframes, nbytes;

    /* ================= net_ping ===================================== */
    sim_reset();
    add_host(ip_ping1, peer_mac);
    icmp_reply_on = 1;
    rtt = 0xDEADu;
    int rc = net_ping(ip_ping1, 5, 1000, &rtt);
    CHECK(rc == 0, "ping rc=%d", rc);
    CHECK(rtt < 1000, "ping rtt=%u", (unsigned)rtt);
    CHECK(arp_req_count == 1 && memcmp(arp_req_last, ip_ping1, 4) == 0,
          "ping should ARP for the peer (count %u)", arp_req_count);
    {
        const uint8_t *f = sent_buf[sent_n - 1];
        const uint8_t *p = f + 14;
        const uint8_t *ic = p + 20;
        CHECK(sent_len[sent_n - 1] == 14 + 20 + 8 + 32, "ping frame len=%u",
              (unsigned)sent_len[sent_n - 1]);
        CHECK(memcmp(f, peer_mac, 6) == 0, "ping dst mac");
        CHECK(p[9] == 1 && ip_sum_ok(p), "ping IP header/checksum bad");
        CHECK(ic[0] == 8 && ic[1] == 0, "ping ICMP type/code");
        CHECK(get16(ic + 4) == 0x1234 && get16(ic + 6) == 5, "ping id/seq");
        CHECK(fold_sum(raw_sum(ic, 8 + 32, 0)) == 0xFFFFu, "ping ICMP checksum bad");
        CHECK(memcmp(ic + 8, "0123456789abcdefghijklmnopqrstuv", 32) == 0,
              "ping payload");
    }

    /* wrong-seq reply first, then the real one: must ignore the noise */
    sim_reset();
    add_host(ip_ping2, peer_mac);
    icmp_reply_on = 1;
    ping_noise = 1;
    rc = net_ping(ip_ping2, 9, 1000, &rtt);
    CHECK(rc == 0, "ping-noise rc=%d (should skip the wrong seq)", rc);

    /* reply dropped, then timeout: only one request per net_ping call */
    sim_reset();
    add_host(ip_ping3, peer_mac);
    icmp_reply_on = 1;
    ping_drop_first = 1;
    rc = net_ping(ip_ping3, 3, 1000, &rtt);
    CHECK(rc == -1, "ping-drop rc=%d", rc);
    {
        unsigned icmp_sent = 0;
        for (unsigned i = 0; i < sent_n; i++)
            if (get16(sent_buf[i] + 12) == 0x0800u && sent_buf[i][14 + 9] == 1)
                icmp_sent++;
        CHECK(icmp_sent == 1, "ping-drop sent %u ICMP requests", icmp_sent);
    }

    /* host does not answer ARP: no ICMP is sent */
    sim_reset();
    rc = net_ping(ip_noarp, 1, 1000, &rtt);
    CHECK(rc == -1, "ping-noarp rc=%d", rc);
    CHECK(sent_n == 1, "ping-noarp sent %u frames (ARP only expected)", sent_n);

    /* ================= net_tcping =================================== */
    /* open: SYN, a bogus SYN-ACK (wrong ack) which must be ignored, real
       SYN-ACK, then our RST|ACK */
    sim_reset();
    add_host(ip_tcp1, peer_mac);
    tcp_port = 80;
    tcp_mode = TCP_OPEN;
    tcp_noise = 1;
    rc = net_tcping(ip_tcp1, 80, 1000, &rtt);
    CHECK(rc == 0, "tcping-noise rc=%d (bogus SYN-ACK accepted?)", rc);
    {
        const uint8_t *f = sent_buf[sent_n - 1];
        const uint8_t *t = f + 14 + 20;
        CHECK(sent_len[sent_n - 1] >= 14 + 40, "tcping last frame short");
        CHECK(t[13] == 0x14, "tcping last flags=%02x (RST|ACK expected)", t[13]);
        uint16_t syn_sport = 0;
        for (unsigned i = 0; i < sent_n; i++)
            if (get16(sent_buf[i] + 12) == 0x0800u &&
                sent_buf[i][14 + 9] == 6u && (sent_buf[i][14 + 33] & 0x02u))
                syn_sport = get16(sent_buf[i] + 14 + 20);
        CHECK(get16(t) == syn_sport && get16(t + 2) == 80,
              "tcping RST ports %u->%u (SYN sport %u)",
              get16(t), get16(t + 2), syn_sport);
        CHECK(get32(t + 8) == 7001u, "tcping RST ack=%u", (unsigned)get32(t + 8));
        /* first frame is the SYN */
        const uint8_t *syn_ip = 0;
        for (unsigned i = 0; i < sent_n && !syn_ip; i++)
            if (get16(sent_buf[i] + 12) == 0x0800u &&
                sent_buf[i][14 + 9] == 6u &&
                (sent_buf[i][14 + 20 + 13] & 0x02u))
                syn_ip = sent_buf[i] + 14;
        CHECK(syn_ip != 0, "tcping sent no SYN");
        if (syn_ip) {
            const uint8_t *t0 = syn_ip + 20;
            CHECK(t0[13] == 0x02 && get32(t0 + 8) == 0, "tcping SYN flags/ack");
            CHECK(get16(t0) != 0 && get16(t0 + 2) == 80, "tcping SYN ports");
            CHECK(ip_sum_ok(syn_ip), "tcping SYN IP checksum bad");
            CHECK(tcp_sum_ok(syn_ip), "tcping SYN TCP checksum bad");
        }
    }
    /* wrong-ack SYN-ACK only: must time out, not report open */
    sim_reset();
    add_host(ip_tcp2, peer_mac);
    tcp_port = 80;
    tcp_mode = TCP_OPEN;
    tcp_noise = 1;
    tcp_noise_only = 1;
    rc = net_tcping(ip_tcp2, 80, 1000, &rtt);
    CHECK(rc == -1, "tcping-bogus-only rc=%d (should be timeout)", rc);

    sim_reset();
    add_host(ip_tcp3, peer_mac);
    tcp_port = 443;
    tcp_mode = TCP_REFUSED;
    rc = net_tcping(ip_tcp3, 443, 1000, &rtt);
    CHECK(rc == 1, "tcping-refused rc=%d", rc);
    CHECK(sent_n == 2, "tcping-refused sent %u frames (ARP+SYN expected)", sent_n);

    sim_reset();
    add_host(ip_tcp4, peer_mac);
    tcp_port = 8080;
    tcp_mode = TCP_SILENT;
    rc = net_tcping(ip_tcp4, 8080, 1000, &rtt);
    CHECK(rc == -1, "tcping-silent rc=%d", rc);

    /* ================= net_arpscan ================================== */
    sim_reset();
    {
        static const uint8_t a_ip[4] = { 192, 168, 1, 10 };
        static const uint8_t b_ip[4] = { 192, 168, 1, 12 };
        static const uint8_t c_ip[4] = { 192, 168, 1, 20 };
        static const uint8_t a_mac[6] = { 0xAA, 0, 0, 0, 0, 0x0A };
        static const uint8_t b_mac[6] = { 0xBB, 0, 0, 0, 0, 0x0C };
        static const uint8_t c_mac[6] = { 0xCC, 0, 0, 0, 0, 0x14 };
        struct net_arp_entry out[8];
        static const uint8_t first[4] = { 192, 168, 1, 10 };

        add_host(a_ip, a_mac);
        add_host(b_ip, b_mac);
        add_host(c_ip, c_mac);
        hosts[0].dup_arp = 1;       /* duplicate reply must not duplicate */

        int n = net_arpscan(first, 4, 300, out, 8);
        CHECK(n == 2, "arpscan found %d (want 2)", n);
        int seen_a = 0, seen_b = 0;
        for (int i = 0; i < n; i++) {
            if (memcmp(out[i].ip, a_ip, 4) == 0 &&
                memcmp(out[i].mac, a_mac, 6) == 0) seen_a++;
            if (memcmp(out[i].ip, b_ip, 4) == 0 &&
                memcmp(out[i].mac, b_mac, 6) == 0) seen_b++;
        }
        CHECK(seen_a == 1 && seen_b == 1,
              "arpscan entries a=%d b=%d", seen_a, seen_b);
    }
    /* our own address is never probed */
    sim_reset();
    {
        static const uint8_t self[4] = { 192, 168, 1, 50 };
        static const uint8_t mac[6] = { 0xAA, 0, 0, 0, 0, 0x50 };
        struct net_arp_entry out[4];
        add_host(self, mac);
        int n = net_arpscan(self, 2, 200, out, 4);
        CHECK(n == 0, "arpscan-self found %d", n);
        CHECK(arp_req_count == 1 && memcmp(arp_req_last, "\xC0\xA8\x01\x33", 4) == 0,
              "arpscan-self probed %u.%u.%u.%u (%u reqs)",
              arp_req_last[0], arp_req_last[1], arp_req_last[2], arp_req_last[3],
              arp_req_count);
    }

    /* ================= net_wol ====================================== */
    sim_reset();
    {
        static const uint8_t mac[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
        static const uint8_t bcast[4] = { 255, 255, 255, 255 };
        int sent = net_wol(mac, bcast, 9, 3);
        CHECK(sent == 3, "wol sent %d", sent);
        CHECK(sent_n == 3, "wol captured %u frames", sent_n);
        for (unsigned k = 0; k < 3; k++) {
            const uint8_t *f = sent_buf[k];
            const uint8_t *p = f + 14;
            const uint8_t *u = p + 20;
            const uint8_t *d = u + 8;
            CHECK(memcmp(f, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0,
                  "wol[%u] dst not broadcast", k);
            CHECK(memcmp(f + 6, board_mac, 6) == 0, "wol[%u] src mac", k);
            CHECK(get16(f + 12) == 0x0800u && p[9] == 17, "wol[%u] not IPv4/UDP", k);
            CHECK(ip_sum_ok(p), "wol[%u] IP checksum bad", k);
            CHECK(memcmp(p + 16, bcast, 4) == 0, "wol[%u] IP dst", k);
            CHECK(get16(p + 2) == 20 + 8 + 102, "wol[%u] IP len=%u", k, get16(p + 2));
            CHECK(get16(u) == 5000 && get16(u + 2) == 9, "wol[%u] UDP ports", k);
            CHECK(get16(u + 4) == 8 + 102, "wol[%u] UDP len", k);
            CHECK(get16(u + 6) == 0 || udp_sum_ok(p), "wol[%u] UDP checksum", k);
            int ok = 1;
            for (int i = 0; i < 6; i++)
                if (d[i] != 0xFF) ok = 0;
            for (int r = 0; r < 16; r++)
                if (memcmp(d + 6 + r * 6, mac, 6) != 0) ok = 0;
            CHECK(ok, "wol[%u] magic payload wrong", k);
        }
    }

    /* ================= net_udp_send + next_hop ====================== */
    /* on-subnet: ARP for the host itself, frame to its MAC */
    sim_reset();
    add_host(ip_udp1, peer_mac);
    rc = net_udp_send(ip_udp1, 5000, 5001, "abc", 3);
    CHECK(rc == 0, "udp-local rc=%d", rc);
    CHECK(arp_req_count == 1 && memcmp(arp_req_last, ip_udp1, 4) == 0,
          "udp-local ARP target %u.%u.%u.%u", arp_req_last[0], arp_req_last[1],
          arp_req_last[2], arp_req_last[3]);
    {
        const uint8_t *f = sent_buf[sent_n - 1];
        const uint8_t *p = f + 14;
        const uint8_t *u = p + 20;
        CHECK(memcmp(f, peer_mac, 6) == 0, "udp-local dst mac");
        CHECK(memcmp(f + 6, board_mac, 6) == 0, "udp-local src mac");
        CHECK(memcmp(p + 16, ip_udp1, 4) == 0, "udp-local IP dst");
        CHECK(memcmp(p + 12, "\xC0\xA8\x01\x32", 4) == 0, "udp-local IP src");
        CHECK(get16(p + 2) == 20 + 8 + 3 && p[9] == 17, "udp-local IP len/proto");
        CHECK(ip_sum_ok(p), "udp-local IP checksum bad");
        CHECK(get16(u) == 5000 && get16(u + 2) == 5001 &&
              get16(u + 4) == 8 + 3, "udp-local ports/len");
        CHECK(udp_sum_ok(p), "udp-local UDP checksum bad");
        CHECK(memcmp(u + 8, "abc", 3) == 0, "udp-local payload");
        CHECK(sent_len[sent_n - 1] == 14 + 20 + 8 + 3, "udp-local frame len");
    }
    /* second send to the same host does not ARP again */
    rc = net_udp_send(ip_udp1, 5000, 5002, "x", 1);
    CHECK(rc == 0, "udp-local-2 rc=%d", rc);
    CHECK(arp_req_count == 1, "udp-local-2 ARP count=%u (cache miss?)", arp_req_count);
    CHECK(udp_sum_ok(sent_buf[sent_n - 1] + 14), "udp-odd-len checksum bad");

    /* off-subnet with a configured gateway: ARP for the gateway, IP dst
       stays the remote address */
    sim_reset();
    add_host(gw_ip, gw_mac);
    net_set_gateway(gw_ip);
    {
        static const uint8_t remote[4] = { 8, 8, 8, 8 };
        rc = net_udp_send(remote, 5000, 53, "q", 1);
        CHECK(rc == 0, "udp-remote rc=%d", rc);
        CHECK(arp_req_count == 1 && memcmp(arp_req_last, gw_ip, 4) == 0,
              "udp-remote ARP target %u.%u.%u.%u", arp_req_last[0], arp_req_last[1],
              arp_req_last[2], arp_req_last[3]);
        const uint8_t *f = sent_buf[sent_n - 1];
        const uint8_t *p = f + 14;
        CHECK(memcmp(f, gw_mac, 6) == 0, "udp-remote dst mac");
        CHECK(memcmp(p + 16, remote, 4) == 0, "udp-remote IP dst");
        CHECK(udp_sum_ok(p) && ip_sum_ok(p), "udp-remote checksums bad");
    }

    /* off-subnet with no gateway set: falls back to <subnet>.1 */
    sim_reset();
    {
        static const uint8_t my2[4] = { 10, 0, 0, 50 };
        static const uint8_t gw2[4] = { 10, 0, 0, 1 };
        static const uint8_t gw2mac[6] = { 0x02, 0, 0, 0, 0, 1 };
        static const uint8_t remote[4] = { 8, 8, 4, 4 };
        add_host(gw2, gw2mac);
        net_set_ip(my2);
        rc = net_udp_send(remote, 5000, 53, "q", 1);
        CHECK(rc == 0, "udp-fallback rc=%d", rc);
        CHECK(arp_req_count == 1 && memcmp(arp_req_last, gw2, 4) == 0,
              "udp-fallback ARP target %u.%u.%u.%u", arp_req_last[0], arp_req_last[1],
              arp_req_last[2], arp_req_last[3]);
        const uint8_t *p = sent_buf[sent_n - 1] + 14;
        CHECK(memcmp(p + 12, my2, 4) == 0, "udp-fallback IP src");
        CHECK(memcmp(p + 16, remote, 4) == 0, "udp-fallback IP dst");
    }

    /* ARP failure: net_udp_send reports -1 and sends nothing */
    sim_reset();
    rc = net_udp_send(ip_udp_noarp, 5000, 5001, "abc", 3);
    CHECK(rc == -1, "udp-noarp rc=%d", rc);
    CHECK(sent_n == 1, "udp-noarp sent %u frames (ARP only expected)", sent_n);

    /* ================= net_udp_count ================================= */
    sim_reset();
    add_host(peer_ip, peer_mac);
    {
        static const uint8_t ten[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
        static const uint8_t twenty[20] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
                                            1, 2, 3, 4, 5, 6, 7, 8, 9, 0 };
        queue_udp(peer_ip, peer_mac, 4000, 5001, ten, 10);
        queue_udp(peer_ip, peer_mac, 4000, 5002, ten, 10);   /* wrong port */
        queue_udp(peer_ip, peer_mac, 4000, 5001, twenty, 20);
        /* an ICMP echo request mixed in: answered, not counted */
        {
            uint8_t f[14 + 20 + 8 + 4], *p = f + 14, *ic = p + 20;
            memset(f, 0, sizeof f);
            memcpy(f, board_mac, 6);
            memcpy(f + 6, peer_mac, 6);
            put16(f + 12, 0x0800);
            p[0] = 0x45;
            put16(p + 2, 32);
            p[8] = 64; p[9] = 1;
            memcpy(p + 12, peer_ip, 4);
            memcpy(p + 16, net_ip(), 4);
            put16(p + 10, (uint16_t)~fold_sum(raw_sum(p, 20, 0)));
            ic[0] = 8; ic[1] = 0;
            put16(ic + 4, 0x7777); put16(ic + 6, 1);
            put16(ic + 2, (uint16_t)~fold_sum(raw_sum(ic, 12, 0)));
            enqueue(f, sizeof f);
        }
        nframes = nbytes = 0xDEADu;
        uint32_t el = net_udp_count(5001, 100, &nframes, &nbytes);
        CHECK(nframes == 2, "udp_count frames=%u (want 2)", (unsigned)nframes);
        CHECK(nbytes == 30, "udp_count bytes=%u (want 30)", (unsigned)nbytes);
        CHECK(el >= 100, "udp_count elapsed=%u", (unsigned)el);
        int icmp_sent = 0;
        for (unsigned i = 0; i < sent_n; i++)
            if (get16(sent_buf[i] + 12) == 0x0800u && sent_buf[i][14 + 9] == 1)
                icmp_sent++;
        CHECK(icmp_sent == 1, "udp_count ICMP answer count=%d", icmp_sent);
    }

    /* ================= net_poll: ARP + ICMP responders ============== */
    sim_reset();
    {
        uint8_t a[28], icf[20 + 8 + 4];
        static const uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        static const uint8_t zero[6] = { 0, 0, 0, 0, 0, 0 };
        memset(a, 0, sizeof a);
        put16(a + 0, 1); put16(a + 2, 0x0800); a[4] = 6; a[5] = 4;
        put16(a + 6, 1);
        memcpy(a + 8, peer_mac, 6);
        memcpy(a + 14, peer_ip, 4);
        memcpy(a + 18, zero, 6);
        memcpy(a + 24, net_ip(), 4);
        queue_eth(0x0806u, bcast, peer_mac, a, sizeof a);
        sent_n = 0;
        net_poll();
        CHECK(sent_n == 1, "poll ARP reply count %u", sent_n);
        if (sent_n == 1) {
            const uint8_t *f = sent_buf[0];
            const uint8_t *ra = f + 14;
            CHECK(get16(f + 12) == 0x0806u, "poll ARP type");
            CHECK(get16(ra + 6) == 2u, "poll ARP op %u", get16(ra + 6));
            CHECK(memcmp(ra + 8, board_mac, 6) == 0, "poll ARP sender mac");
            CHECK(memcmp(ra + 14, net_ip(), 4) == 0, "poll ARP sender ip");
            CHECK(memcmp(ra + 18, peer_mac, 6) == 0, "poll ARP target mac");
            CHECK(memcmp(ra + 24, peer_ip, 4) == 0, "poll ARP target ip");
        }

        memset(icf, 0, sizeof icf);
        icf[0] = 0x45; put16(icf + 2, (uint16_t)sizeof icf);
        icf[8] = 64; icf[9] = 1;
        memcpy(icf + 12, peer_ip, 4);
        memcpy(icf + 16, net_ip(), 4);
        put16(icf + 10, (uint16_t)~fold_sum(raw_sum(icf, 20, 0)));
        uint8_t *ic = icf + 20;
        ic[0] = 8; ic[1] = 0;
        put16(ic + 4, 0x5555); put16(ic + 6, 7);
        ic[8] = 'p'; ic[9] = 'o'; ic[10] = 'l'; ic[11] = 'l';
        put16(ic + 2, (uint16_t)~fold_sum(raw_sum(ic, 12, 0)));
        queue_eth(0x0800u, board_mac, peer_mac, icf, sizeof icf);
        sent_n = 0;
        net_poll();
        CHECK(sent_n == 1, "poll ICMP reply count %u", sent_n);
        if (sent_n == 1) {
            const uint8_t *f = sent_buf[0];
            const uint8_t *ric = f + 14 + 20;
            CHECK(get16(f + 12) == 0x0800u && f[14 + 9] == 1, "poll ICMP frame");
            CHECK(ric[0] == 0u && get16(ric + 4) == 0x5555u &&
                  get16(ric + 6) == 7u, "poll ICMP reply fields");
            CHECK(memcmp(ric + 8, "poll", 4) == 0, "poll ICMP payload");
            CHECK(tc_frame_csum_ok(f, sent_len[0]), "poll ICMP reply checksum");
        }

        /* foreign destinations: ignored, nothing sent */
        memcpy(a + 24, "\xC0\xA8\x01\x63", 4);       /* 192.168.1.99 */
        queue_eth(0x0806u, bcast, peer_mac, a, sizeof a);
        memcpy(icf + 16, "\xC0\xA8\x01\x63", 4);
        put16(icf + 10, 0);
        put16(icf + 10, (uint16_t)~fold_sum(raw_sum(icf, 20, 0)));
        put16(ic + 2, 0);
        put16(ic + 2, (uint16_t)~fold_sum(raw_sum(ic, 12, 0)));
        queue_eth(0x0800u, board_mac, peer_mac, icf, sizeof icf);
        sent_n = 0;
        net_poll();
        CHECK(sent_n == 0, "poll foreign frames sent %u frames", sent_n);
        uint32_t na, ni, no;
        net_counters(&na, &ni, &no);
        CHECK(na >= 1 && ni >= 1, "poll counters arp %u icmp %u",
              (unsigned)na, (unsigned)ni);
    }

    /* ================= DNS parser =================================== */
    sim_reset();
    add_host(peer_ip, peer_mac);
    dns_mode = 0;
    {
        uint8_t out[4] = { 0, 0, 0, 0 };
        uint16_t id = 0;
        int r = net_dns_a(peer_ip, "example.com", out, 300u, &id, 53u);
        CHECK(r == 0, "dns normal rc=%d", r);
        CHECK(out[0] == 9 && out[1] == 8 && out[2] == 7 && out[3] == 6,
              "dns A %u.%u.%u.%u", out[0], out[1], out[2], out[3]);
    }
    sim_reset();
    add_host(peer_ip, peer_mac);
    dns_mode = 1;
    {
        uint8_t out[4];
        uint16_t id = 0;
        int r = net_dns_a(peer_ip, "example.com", out, 300u, &id, 53u);
        CHECK(r == -1, "dns-noA rc=%d", r);
    }
    sim_reset();
    add_host(peer_ip, peer_mac);
    dns_mode = 2;
    {
        uint8_t out[4];
        uint16_t id = 0;
        int r = net_dns_a(peer_ip, "example.com", out, 100u, &id, 53u);
        CHECK(r == -1, "dns-wrong-id rc=%d", r);
    }

    /* ================= DHCP parser ================================== */
    sim_reset();
    dhcp_mode = 0;
    {
        struct net_dhcp_lease L;
        memset(&L, 0, sizeof L);
        int r = net_dhcp(&L, 1000u);
        CHECK(r == 0, "dhcp rc=%d", r);
        CHECK(L.ip[0] == 192 && L.ip[1] == 168 && L.ip[2] == 64 &&
              L.ip[3] == 203, "dhcp ip %u.%u.%u.%u",
              L.ip[0], L.ip[1], L.ip[2], L.ip[3]);
        CHECK(L.mask[0] == 255 && L.mask[1] == 255 && L.mask[2] == 255 &&
              L.mask[3] == 0, "dhcp mask");
        CHECK(memcmp(L.gw, dhcp_gw, 4) == 0 &&
              memcmp(L.dns, dhcp_gw, 4) == 0, "dhcp gw/dns");
        CHECK(L.seconds == 3600u, "dhcp lease %u", (unsigned)L.seconds);
    }
    sim_reset();
    dhcp_mode = 1;
    {
        struct net_dhcp_lease L;
        int r = net_dhcp(&L, 1000u);
        CHECK(r == -2, "dhcp-nak rc=%d", r);
    }
    sim_reset();
    dhcp_mode = 2;
    {
        struct net_dhcp_lease L;
        int r = net_dhcp(&L, 200u);
        CHECK(r == -1, "dhcp-silent rc=%d", r);
    }

    /* ================= LLDP wait (VLAN tag allowed) ================= */
    sim_reset();
    {
        uint8_t fr[64], oth[64], buf[80];
        memset(fr, 0, sizeof fr);
        memset(fr, 0xFF, 6);
        memcpy(fr + 6, peer_mac, 6);
        put16(fr + 12, 0x8100);
        put16(fr + 14, 0x0001);
        put16(fr + 16, 0x88CC);
        for (unsigned i = 18; i < sizeof fr; i++)
            fr[i] = (uint8_t)(i * 3u + 1u);
        memset(oth, 0, sizeof oth);
        memcpy(oth, board_mac, 6);
        memcpy(oth + 6, peer_mac, 6);
        put16(oth + 12, 0x0800);
        enqueue(oth, sizeof oth);
        enqueue(fr, sizeof fr);
        int n = net_lldp_wait(100u, buf, sizeof buf);
        CHECK(n == (int)sizeof fr, "lldp wait len %d", n);
        CHECK(n == (int)sizeof fr && memcmp(buf, fr, sizeof fr) == 0,
              "lldp wait content");
        memset(buf, 0, sizeof buf);
        n = net_lldp_wait(100u, buf, sizeof buf);
        CHECK(n == 0, "lldp timeout len %d", n);
    }

    /* ================= ARP cache keeps several peers ================= */
    sim_reset();
    {
        static const uint8_t ipa[4] = { 192, 168, 1, 70 };
        static const uint8_t ipb[4] = { 192, 168, 1, 71 };
        static const uint8_t ma[6] = { 0x02, 0, 0, 0, 0, 0x70 };
        static const uint8_t mb[6] = { 0x02, 0, 0, 0, 0, 0x71 };
        add_host(ipa, ma);
        add_host(ipb, mb);
        rc = net_udp_send(ipa, 5000, 5001, "a", 1);
        CHECK(rc == 0 && arp_req_count == 1, "arp-cache A rc=%d arps=%u",
              rc, arp_req_count);
        rc = net_udp_send(ipb, 5000, 5001, "b", 1);
        CHECK(rc == 0 && arp_req_count == 2, "arp-cache B rc=%d arps=%u",
              rc, arp_req_count);
        rc = net_udp_send(ipa, 5000, 5001, "c", 1);
        CHECK(rc == 0 && arp_req_count == 2, "arp-cache A again rc=%d arps=%u",
              rc, arp_req_count);
        const uint8_t *f = sent_buf[sent_n - 1];
        CHECK(memcmp(f, ma, 6) == 0, "arp-cache wrong mac for A");
    }

    /* ================= LLDP TLV parser ============================== */
    {
        uint8_t fr[128], vf[140];
        uint32_t n = 0;
        memcpy(fr, "\x01\x80\xC2\x00\x00\x0E", 6); n = 6;
        memcpy(fr + 6, peer_mac, 6); n = 12;
        put16(fr + 12, 0x88CCu); n = 14;
        /* chassis: subtype 4 + MAC */
        put16(fr + n, (uint16_t)((1u << 9) | 7u)); n += 2;
        fr[n++] = 4; memcpy(fr + n, board_mac, 6); n += 6;
        /* port: subtype 5 + "eth0" */
        put16(fr + n, (uint16_t)((2u << 9) | 5u)); n += 2;
        fr[n++] = 5; fr[n++] = 'e'; fr[n++] = 't'; fr[n++] = 'h'; fr[n++] = '0';
        /* ttl 120 */
        put16(fr + n, (uint16_t)((3u << 9) | 2u)); n += 2;
        fr[n++] = 0; fr[n++] = 120;
        /* system name "sw1" */
        put16(fr + n, (uint16_t)((5u << 9) | 3u)); n += 2;
        fr[n++] = 's'; fr[n++] = 'w'; fr[n++] = '1';
        /* management address: 6 bytes, subtype 5, if 1, ip 10.0.0.1 */
        put16(fr + n, (uint16_t)((8u << 9) | 6u)); n += 2;
        fr[n++] = 5; fr[n++] = 1; fr[n++] = 10; fr[n++] = 0;
        fr[n++] = 0; fr[n++] = 1;
        uint32_t no_end = n;
        put16(fr + n, 0); n += 2;                    /* end of LLDPDU */

        struct net_lldp_info inf;
        int r = net_lldp_parse(fr, n, &inf);
        CHECK(r == 0, "lldp parse rc=%d", r);
        CHECK(inf.end_seen == 1 && inf.vlan == 0 && inf.ttl == 120,
              "lldp parse header end=%d vlan=%u ttl=%u",
              inf.end_seen, inf.vlan, inf.ttl);
        CHECK(inf.chassis_len == 7 && inf.chassis && inf.chassis[0] == 4 &&
              memcmp(inf.chassis + 1, board_mac, 6) == 0, "lldp parse chassis");
        CHECK(inf.port_len == 5 && inf.port && inf.port[0] == 5 &&
              memcmp(inf.port + 1, "eth0", 4) == 0, "lldp parse port");
        CHECK(inf.system_len == 3 && inf.system &&
              memcmp(inf.system, "sw1", 3) == 0, "lldp parse system");
        CHECK(inf.mgmt_len == 6 && inf.mgmt && inf.mgmt[2] == 10 &&
              inf.mgmt[5] == 1, "lldp parse mgmt");
        CHECK(inf.tlvs == 5, "lldp parse tlvs=%u", inf.tlvs);

        /* VLAN tagged copy */
        memcpy(vf, fr, 12);
        put16(vf + 12, 0x8100u);
        put16(vf + 14, 0x0005u);
        put16(vf + 16, 0x88CCu);
        memcpy(vf + 18, fr + 14, n - 14);
        r = net_lldp_parse(vf, n + 4, &inf);
        CHECK(r == 0 && inf.vlan == 5 && inf.ttl == 120,
              "lldp parse vlan rc=%d vlan=%u ttl=%u", r, inf.vlan, inf.ttl);

        /* missing end TLV -> malformed */
        r = net_lldp_parse(fr, no_end, &inf);
        CHECK(r == -1, "lldp parse no-end rc=%d", r);
        /* TLV length past the frame -> malformed */
        r = net_lldp_parse(fr, 14 + 2 + 3, &inf);
        CHECK(r == -1, "lldp parse truncated rc=%d", r);
        /* wrong ethertype */
        put16(fr + 12, 0x0800u);
        r = net_lldp_parse(fr, n, &inf);
        CHECK(r == -1, "lldp parse wrong type rc=%d", r);
    }

    CHECK(bad_csum == 0, "%u outgoing frame(s) with a bad checksum", bad_csum);

    if (failures) {
        printf("net simulation: %d failure(s)\n", failures);
        return 1;
    }
    printf("net simulation: all checks passed\n");
    return 0;
}

