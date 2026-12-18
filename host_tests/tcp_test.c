/* Host simulation of the TCP client (net_tcpecho and the open/send/recv/
 * close building blocks): the eth_* stubs below are a virtual echo server
 * on a virtual wire. eth_send captures the client segment; the next
 * eth_recv produces the server's replies. Faults can be injected: lost
 * SYN-ACK, lost ACK, a lost echo segment (retransmitted on a duplicate
 * ACK), refusal (RST), early close (FIN) and silence. Virtual time
 * advances when the wire is idle, so the 2 s timeouts run instantly. */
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
static const uint8_t server_mac[6] = { 0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC };
static const uint8_t server_ip[4] = { 192, 168, 1, 99 };
static const uint8_t board_ip[4] = { 192, 168, 1, 50 };
#define SRV_PORT 4321u
#define CLI_PORT 5303u
static uint16_t cli_sport = CLI_PORT;   /* from the client's latest SYN */

void eth_get_mac(uint8_t out[6]) { memcpy(out, board_mac, 6); }
int eth_tx_ready(void) { return 1; }
void eth_link_task(void) { }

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

/* ---- client -> server capture -------------------------------------- */
static uint8_t last_tx[1600];
static uint32_t last_tx_len;

/* ---- server -> client queue ---------------------------------------- */
static uint8_t rxq[256][1600];
static uint32_t rxq_len[256];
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
    memcpy(rxq[rx_tail % 256], tmp, len);
    rxq_len[rx_tail % 256] = len;
    rx_tail++;
}

static void queue_tcp(uint16_t sport, uint16_t dport, uint32_t seq,
                      uint32_t ack, uint8_t flags, const uint8_t *data,
                      uint32_t dlen)
{
    uint8_t f[1600];
    memcpy(f, board_mac, 6);
    memcpy(f + 6, server_mac, 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t *ip = f + 14;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 20 + dlen));
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip + 12, server_ip, 4);
    memcpy(ip + 16, board_ip, 4);
    uint8_t *t = ip + 20;
    put16(t, sport);
    put16(t + 2, dport);
    put32(t + 4, seq);
    put32(t + 8, ack);
    t[12] = 5 << 4;
    t[13] = flags;
    put16(t + 14, 4096);
    if (dlen)
        memcpy(t + 20, data, dlen);
    enqueue(f, 14 + 20 + 20 + dlen);
}

static void queue_arp_reply(void)
{
    uint8_t f[64];
    memset(f, 0, sizeof f);
    memcpy(f, board_mac, 6);
    memcpy(f + 6, server_mac, 6);
    f[12] = 0x08; f[13] = 0x06;
    uint8_t *a = f + 14;
    put16(a + 0, 1);
    put16(a + 2, 0x0800);
    a[4] = 6; a[5] = 4;
    put16(a + 6, 2);
    memcpy(a + 8, server_mac, 6);
    memcpy(a + 14, server_ip, 4);
    memcpy(a + 18, board_mac, 6);
    memcpy(a + 24, board_ip, 4);
    enqueue(f, 14 + 28);
}

/* ---- virtual echo server ------------------------------------------- */
enum { SRV_NORMAL, SRV_REFUSE, SRV_SILENT };
static int srv_mode;
static int syn_count;
static int synack_drop_left;
static int ack_drop_left;
static int lost_echo_seg = -1;   /* drop this echo segment (0-based) once */
static uint32_t echo_chunk;      /* echo segment size, 512 default */
static uint32_t close_after;     /* send FIN after this many echo bytes, 0=never */

static int srv_established;
static int srv_fin_sent;
static uint32_t srv_isn;
static uint32_t srv_isn_base;    /* first SYN: base + 0x1000 */
static uint32_t srv_seq;         /* next new sequence the server will send */
static uint32_t srv_una;         /* highest ack from the client */
static uint32_t cli_next;        /* next client sequence expected */
static uint8_t echo_buf[8192];
static uint32_t echo_len;
static uint32_t echo_sent;
static unsigned echo_seg_index;

static void srv_pump_echo(void)
{
    if (!srv_established || srv_fin_sent)
        return;
    uint32_t acked = srv_una - (srv_isn + 1u);
    if (echo_len == 0 || echo_sent >= echo_len)
        return;
    /* stop-and-wait: only send while everything sent so far is acked */
    if (echo_sent != acked)
        return;
    if (close_after && echo_sent >= close_after) {
        queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x11, 0, 0);
        srv_seq++;
        srv_fin_sent = 1;
        srv_established = 0;
        return;
    }
    uint32_t chunk = echo_len - echo_sent > echo_chunk ? echo_chunk : echo_len - echo_sent;
    if (close_after && echo_sent + chunk > close_after)
        chunk = close_after - echo_sent;
    if ((int)echo_seg_index == lost_echo_seg) {
        lost_echo_seg = -1;          /* dropped on the wire, but counted as sent */
        echo_sent += chunk;
        srv_seq += chunk;
        echo_seg_index++;
        return;
    }
    queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x18 /* PSH|ACK */,
              echo_buf + echo_sent, chunk);
    echo_sent += chunk;
    srv_seq += chunk;
    echo_seg_index++;
}

static void srv_retransmit(void)
{
    uint32_t off = (srv_una > srv_isn + 1u) ? srv_una - (srv_isn + 1u) : 0u;
    if (off >= echo_sent)
        return;
    uint32_t chunk = echo_sent - off > echo_chunk ? echo_chunk : echo_sent - off;
    queue_tcp(SRV_PORT, cli_sport, srv_isn + 1u + off, cli_next,
              0x18 /* PSH|ACK */, echo_buf + off, chunk);
}

static void generate(void)
{
    if (last_tx_len >= 14 && get16(last_tx + 12) == 0x0806u) {
        queue_arp_reply();
        return;
    }
    if (last_tx_len < 14 + 20 + 20)
        return;
    const uint8_t *ip = last_tx + 14;
    if (ip[9] != 6u)
        return;
    const uint8_t *t = ip + 20;
    uint32_t tl = last_tx_len - 14 - 20;
    if (get16(t + 2) != SRV_PORT)
        return;
    cli_sport = get16(t);
    uint32_t seq = get32(t + 4);
    uint32_t ack = get32(t + 8);
    uint8_t flags = t[13];
    uint32_t thl = (uint32_t)(t[12] >> 4) * 4u;
    const uint8_t *data = t + thl;
    uint32_t dlen = tl > thl ? tl - thl : 0;

    if (flags & 0x02) {              /* SYN */
        syn_count++;
        if (srv_mode == SRV_SILENT)
            return;
        if (srv_mode == SRV_REFUSE) {
            queue_tcp(SRV_PORT, cli_sport, 0, seq + 1u, 0x14 /* RST|ACK */, 0, 0);
            return;
        }
        if (synack_drop_left > 0) {
            synack_drop_left--;
            return;
        }
        srv_isn = srv_isn_base + (uint32_t)syn_count * 0x1000u;
        srv_seq = srv_isn + 1u;
        srv_una = srv_seq;
        cli_next = seq + 1u;
        srv_established = 1;
        queue_tcp(SRV_PORT, cli_sport, srv_isn, cli_next, 0x12 /* SYN|ACK */, 0, 0);
        return;
    }
    if (flags & 0x04)                /* RST from client */
        return;
    if (!srv_established && !srv_fin_sent)
        return;

    if (flags & 0x01) {              /* FIN */
        if (seq == cli_next)
            cli_next++;
        queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x10 /* ACK */, 0, 0);
        if (!srv_fin_sent) {
            queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x11 /* FIN|ACK */, 0, 0);
            srv_seq++;
            srv_fin_sent = 1;
        }
        return;
    }
    if (dlen) {                      /* client data */
        if (seq == cli_next) {
            if (echo_len + dlen <= sizeof echo_buf) {
                memcpy(echo_buf + echo_len, data, dlen);
                echo_len += dlen;
            }
            cli_next += dlen;
        }
        if (ack_drop_left > 0) {
            ack_drop_left--;
            return;
        }
        queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x10 /* ACK */, 0, 0);
        srv_pump_echo();
        return;
    }
    /* pure ACK */
    if (ack > srv_una && ack <= srv_seq)
        srv_una = ack;
    if (ack < srv_seq)
        srv_retransmit();
    else
        srv_pump_echo();
}

int eth_send(const void *frame, uint32_t len)
{
    if (!tc_frame_csum_ok((const uint8_t *)frame, len))
        bad_csum++;
    /* The server answers at once: a deferred reply would let a later
       client segment overwrite this one before the server saw it. */
    memcpy(last_tx, frame, len);
    last_tx_len = len;
    generate();
    return 0;
}

int eth_recv(void *frame, uint32_t maxlen)
{
    (void)maxlen;
    if (rx_head < rx_tail) {
        uint32_t len = rxq_len[rx_head % 256];
        memcpy(frame, rxq[rx_head % 256], len);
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
    rx_head = rx_tail = 0;
    g_ms = 0;
    srv_mode = SRV_NORMAL;
    syn_count = 0;
    synack_drop_left = 0;
    ack_drop_left = 0;
    lost_echo_seg = -1;
    echo_chunk = 512;
    close_after = 0;
    srv_established = 0;
    srv_fin_sent = 0;
    srv_isn_base = 0x50000000u;
    srv_isn = srv_seq = srv_una = cli_next = 0;
    echo_len = echo_sent = echo_seg_index = 0;
    memset(echo_buf, 0, sizeof echo_buf);
    net_init();
}

static uint8_t got_buf[8192];
static uint32_t got_len;
static unsigned got_calls;

static void sink(const uint8_t *data, uint32_t len, void *ctx)
{
    (void)ctx;
    if (got_len + len <= sizeof got_buf) {
        memcpy(got_buf + got_len, data, len);
        got_len += len;
    }
    got_calls++;
}

static void fill_pattern(uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        b[i] = (uint8_t)(i * 29u + 3u);
}

int main(void)
{
    static uint8_t pattern[8192];
    fill_pattern(pattern, sizeof pattern);
    uint32_t echoed;
    int rc;

    /* 1. small echo, single segment */
    sim_reset();
    got_len = got_calls = 0;
    echoed = 0;
    rc = net_tcpecho(server_ip, SRV_PORT, "hello tcp", 9, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "simple rc=%d", rc);
    CHECK(echoed == 9 && got_len == 9, "simple echoed=%u got=%u",
          (unsigned)echoed, (unsigned)got_len);
    CHECK(got_len == 9 && memcmp(got_buf, "hello tcp", 9) == 0, "simple content");
    CHECK(syn_count == 1, "simple syn_count=%d", syn_count);

    /* 2. 1200 bytes split into 300-byte echo segments, segment 1 lost and
     *    retransmitted on the duplicate ACK */
    sim_reset();
    got_len = got_calls = 0;
    echoed = 0;
    echo_chunk = 300;
    lost_echo_seg = 1;
    rc = net_tcpecho(server_ip, SRV_PORT, pattern, 1200, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "split/lost rc=%d", rc);
    CHECK(got_len == 1200 && memcmp(got_buf, pattern, 1200) == 0,
          "split/lost content len=%u calls=%u", (unsigned)got_len, got_calls);

    /* 3. first SYN-ACK lost, client retries the SYN */
    sim_reset();
    got_len = 0;
    synack_drop_left = 1;
    rc = net_tcpecho(server_ip, SRV_PORT, "retry", 5, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "synack-loss rc=%d", rc);
    CHECK(syn_count == 2, "synack-loss syn_count=%d", syn_count);
    CHECK(got_len == 5 && memcmp(got_buf, "retry", 5) == 0, "synack-loss content");

    /* 4. ACK of client data lost, client retransmits the data; the echo
     *    must appear exactly once */
    sim_reset();
    got_len = got_calls = 0;
    ack_drop_left = 1;
    rc = net_tcpecho(server_ip, SRV_PORT, "once", 4, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "ack-loss rc=%d", rc);
    CHECK(got_len == 4 && memcmp(got_buf, "once", 4) == 0,
          "ack-loss content len=%u calls=%u", (unsigned)got_len, got_calls);
    CHECK(echo_len == 4, "ack-loss server queued %u bytes", (unsigned)echo_len);

    /* 5. refused (RST) */
    sim_reset();
    srv_mode = SRV_REFUSE;
    echoed = 0;
    rc = net_tcpecho(server_ip, SRV_PORT, "x", 1, sink, 0, &echoed, 2000);
    CHECK(rc == 1, "refused rc=%d", rc);
    CHECK(syn_count == 1, "refused syn_count=%d", syn_count);

    /* 6. server closes after 600 of 1000 bytes: short echo, code 2 */
    sim_reset();
    got_len = 0;
    echoed = 0;
    close_after = 600;
    rc = net_tcpecho(server_ip, SRV_PORT, pattern, 1000, sink, 0, &echoed, 2000);
    CHECK(rc == 2, "early-close rc=%d", rc);
    CHECK(echoed == 600 && got_len == 600, "early-close echoed=%u got=%u",
          (unsigned)echoed, (unsigned)got_len);
    CHECK(got_len == 600 && memcmp(got_buf, pattern, 600) == 0, "early-close content");

    /* 7. silent server: SYN + 5 retries, then timeout */
    sim_reset();
    srv_mode = SRV_SILENT;
    echoed = 0;
    rc = net_tcpecho(server_ip, SRV_PORT, "x", 1, sink, 0, &echoed, 2000);
    CHECK(rc == -1, "silent rc=%d", rc);
    CHECK(syn_count == 6, "silent syn_count=%d (1 + 5 retries expected)", syn_count);

    /* 8. client ISN near 2^32: our sequence numbers wrap during the echo */
    sim_reset();
    got_len = got_calls = 0;
    echoed = 0;
    g_ms = 0xDFFFFFF0u;              /* c->seq = 0x20000000 + g_ms = 0xFFFFFFF0 */
    rc = net_tcpecho(server_ip, SRV_PORT, "wrap client isn", 15, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "wrap-client rc=%d", rc);
    CHECK(got_len == 15 && memcmp(got_buf, "wrap client isn", 15) == 0,
          "wrap-client content len=%u", (unsigned)got_len);

    /* 9. server ISN near 2^32: its sequence numbers wrap during the echo */
    sim_reset();
    srv_isn_base = 0xFFFFEFFCu;      /* + 0x1000 -> SYN ISN 0xFFFFFFFC */
    got_len = got_calls = 0;
    echoed = 0;
    rc = net_tcpecho(server_ip, SRV_PORT, "wrap server isn", 15, sink, 0, &echoed, 2000);
    CHECK(rc == 0, "wrap-server rc=%d", rc);
    CHECK(got_len == 15 && memcmp(got_buf, "wrap server isn", 15) == 0,
          "wrap-server content len=%u", (unsigned)got_len);

    /* 10. bad arguments */
    sim_reset();
    rc = net_tcpecho(server_ip, SRV_PORT, 0, 5, sink, 0, &echoed, 2000);
    CHECK(rc == -3, "null payload rc=%d", rc);
    rc = net_tcpecho(server_ip, SRV_PORT, "x", 0, sink, 0, &echoed, 2000);
    CHECK(rc == -3, "zero len rc=%d", rc);

    CHECK(bad_csum == 0, "%u outgoing frame(s) with a bad checksum", bad_csum);

    if (failures) {
        printf("tcp simulation: %d failure(s)\n", failures);
        return 1;
    }
    printf("tcp simulation: all checks passed\n");
    return 0;
}

