/* Host simulation of net_tftp_get/put: the eth_* stubs below act as a
 * TFTP server on a virtual wire. eth_send captures the client's packet;
 * the next eth_recv turns it into the server's reply (DATA/ACK/ERROR),
 * with optional one-time packet loss and duplication. Virtual time
 * advances only when the wire is idle, so timeouts run instantly. */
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
#define TID_PORT 40000u
#define LOCAL_PORT 5302u

void eth_get_mac(uint8_t out[6]) { memcpy(out, board_mac, 6); }
int eth_tx_ready(void) { return 1; }
void eth_link_task(void) { }

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* ---- client -> server capture -------------------------------------- */
static uint8_t last_tx[1600];
static uint32_t last_tx_len;
static int tx_pending;

/* ---- server -> client queue ---------------------------------------- */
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

static void queue_udp(uint16_t sport, uint16_t dport,
                      const uint8_t *payload, uint32_t plen)
{
    uint8_t f[1600];
    uint32_t n = 0;
    memcpy(f, board_mac, 6);
    memcpy(f + 6, server_mac, 6);
    f[12] = 0x08; f[13] = 0x00;
    uint8_t *ip = f + 14;
    memset(ip, 0, 20);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(20 + 8 + plen));
    ip[8] = 64;
    ip[9] = 17;
    memcpy(ip + 12, server_ip, 4);
    memcpy(ip + 16, board_ip, 4);
    uint8_t *u = ip + 20;
    put16(u, sport);
    put16(u + 2, dport);
    put16(u + 4, (uint16_t)(8 + plen));
    memcpy(u + 8, payload, plen);
    n = 14 + 20 + 8 + plen;
    enqueue(f, n);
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

/* ---- virtual server state ------------------------------------------ */
enum { MODE_GET, MODE_PUT, MODE_ERROR, MODE_SILENT };
static int mode;
static const uint8_t *srv_file;
static uint32_t srv_file_len;
static uint16_t srv_next, srv_last;
static int srv_acked;
static int drop_data_block;    /* server "loses" this DATA once */
static int dup_data_block;     /* server sends this DATA twice */
static int drop_ack_block;     /* PUT: server drops this ACK once */
static unsigned rrq_count;

static uint8_t received[4096];
static uint32_t received_len;
static uint16_t put_expect;

static void queue_data(uint16_t blk)
{
    uint32_t off = (uint32_t)(blk - 1) * 512u;
    uint32_t chunk = 0;
    if (off < srv_file_len) {
        chunk = srv_file_len - off > 512u ? 512u : srv_file_len - off;
    }
    uint8_t p[4 + 512];
    put16(p, 3);
    put16(p + 2, blk);
    if (chunk)
        memcpy(p + 4, srv_file + off, chunk);
    queue_udp(TID_PORT, LOCAL_PORT, p, 4 + chunk);
    srv_last = blk;
    srv_acked = 0;
    if (dup_data_block == blk) {
        dup_data_block = 0;
        queue_udp(TID_PORT, LOCAL_PORT, p, 4 + chunk);
    }
}

static void queue_error(uint16_t code, const char *msg)
{
    uint8_t p[64];
    uint32_t n = 4;
    put16(p, 5);
    put16(p + 2, code);
    while (*msg)
        p[n++] = (uint8_t)*msg++;
    p[n++] = 0;
    queue_udp(TID_PORT, LOCAL_PORT, p, n);
}

static void queue_ack(uint16_t blk)
{
    uint8_t p[4];
    put16(p, 4);
    put16(p + 2, blk);
    queue_udp(TID_PORT, LOCAL_PORT, p, 4);
}

/* Turn the captured client packet into the server's reply. */
static void generate(void)
{
    tx_pending = 0;
    if (last_tx_len >= 14 && get16(last_tx + 12) == 0x0806u) {
        queue_arp_reply();
        return;
    }
    if (last_tx_len < 42 + 2)
        return;
    const uint8_t *p = last_tx + 42;
    uint32_t plen = last_tx_len - 42;
    uint16_t op = get16(p);
    if (op == 1)
        rrq_count++;
    if (mode == MODE_SILENT)
        return;

    if (mode == MODE_ERROR) {
        if (op == 1)
            queue_error(1, "File not found");
        else if (op == 2)
            queue_error(2, "Access violation");
        return;
    }

    if (mode == MODE_GET) {
        if (op == 1) {                       /* RRQ */
            if (drop_data_block == srv_next) {
                drop_data_block = 0;         /* lost on the wire */
                return;
            }
            queue_data(srv_next);
        } else if (op == 4 && plen >= 4) {   /* ACK */
            uint16_t blk = get16(p + 2);
            if (blk == srv_last && !srv_acked) {
                srv_acked = 1;
                uint32_t off = (uint32_t)(blk - 1) * 512u;
                int was_final = (srv_file_len - off) < 512u ||
                                off >= srv_file_len;
                if (!was_final) {
                    srv_next = (uint16_t)(blk + 1);
                    queue_data(srv_next);
                }
            }
        }
        return;
    }

    /* MODE_PUT */
    if (op == 2) {                           /* WRQ */
        queue_ack(0);
    } else if (op == 3 && plen >= 4) {       /* DATA */
        uint16_t blk = get16(p + 2);
        if (blk == put_expect) {
            memcpy(received + received_len, p + 4, plen - 4);
            received_len += plen - 4;
            put_expect = (uint16_t)(put_expect + 1);
        }
        if (drop_ack_block == blk) {
            drop_ack_block = 0;              /* ACK lost on the wire */
            return;
        }
        queue_ack(blk);
    }
}

int eth_send(const void *frame, uint32_t len)
{
    if (!tc_frame_csum_ok((const uint8_t *)frame, len))
        bad_csum++;
    memcpy(last_tx, frame, len);
    last_tx_len = len;
    tx_pending = 1;
    return 0;
}

int eth_recv(void *frame, uint32_t maxlen)
{
    (void)maxlen;
    if (rx_head >= rx_tail && tx_pending)
        generate();
    if (rx_head < rx_tail) {
        uint32_t len = rxq_len[rx_head % 64];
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
    rx_head = rx_tail = 0;
    tx_pending = 0;
    g_ms = 0;
    mode = MODE_GET;
    srv_file = 0;
    srv_file_len = 0;
    srv_next = 1;
    srv_last = 0;
    srv_acked = 0;
    drop_data_block = 0;
    dup_data_block = 0;
    drop_ack_block = 0;
    rrq_count = 0;
    received_len = 0;
    put_expect = 1;
    net_init();
}

static uint8_t sink_buf[4096];
static uint32_t sink_len;
static unsigned sink_calls;

static void sink(const uint8_t *data, uint32_t len, void *ctx)
{
    (void)ctx;
    memcpy(sink_buf + sink_len, data, len);
    sink_len += len;
    sink_calls++;
}

static void fill_pattern(uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        b[i] = (uint8_t)(i * 31u + 7u);
}

int main(void)
{
    static uint8_t pattern[1200];
    fill_pattern(pattern, sizeof pattern);

    char err_msg[64];
    uint16_t err_code;
    uint32_t bytes;

    /* 1. plain multi-block download */
    sim_reset();
    mode = MODE_GET;
    srv_file = pattern;
    srv_file_len = sizeof pattern;
    sink_len = sink_calls = 0;
    int rc = net_tftp_get(server_ip, "test.txt", 69, sink, 0, &bytes,
                          &err_code, err_msg, sizeof err_msg);
    CHECK(rc == 0, "get rc=%d", rc);
    CHECK(bytes == sizeof pattern, "get bytes=%u", (unsigned)bytes);
    CHECK(sink_len == sizeof pattern &&
          memcmp(sink_buf, pattern, sizeof pattern) == 0,
          "get content mismatch (len %u)", (unsigned)sink_len);
    CHECK(sink_calls == 3, "get sink calls=%u", sink_calls);

    /* 2. first DATA lost, second DATA duplicated: content must be intact,
     *    no payload delivered twice */
    sim_reset();
    mode = MODE_GET;
    srv_file = pattern;
    srv_file_len = sizeof pattern;
    drop_data_block = 1;
    dup_data_block = 2;
    sink_len = sink_calls = 0;
    rc = net_tftp_get(server_ip, "test.txt", 69, sink, 0, &bytes,
                      &err_code, err_msg, sizeof err_msg);
    CHECK(rc == 0, "get-loss rc=%d", rc);
    CHECK(rrq_count == 2, "get-loss rrq_count=%u", rrq_count);
    CHECK(sink_len == sizeof pattern &&
          memcmp(sink_buf, pattern, sizeof pattern) == 0,
          "get-loss content mismatch (len %u)", (unsigned)sink_len);

    /* 3. server ERROR answers the RRQ */
    sim_reset();
    mode = MODE_ERROR;
    sink_len = 0;
    rc = net_tftp_get(server_ip, "missing.txt", 69, sink, 0, &bytes,
                      &err_code, err_msg, sizeof err_msg);
    CHECK(rc == -2, "get-error rc=%d", rc);
    CHECK(err_code == 1, "get-error code=%u", err_code);
    CHECK(strcmp(err_msg, "File not found") == 0, "get-error msg='%s'", err_msg);
    CHECK(sink_len == 0, "get-error delivered %u bytes", (unsigned)sink_len);

    /* 4. silent server: 1 RRQ + 5 retries, then timeout */
    sim_reset();
    mode = MODE_SILENT;
    sink_len = 0;
    rc = net_tftp_get(server_ip, "test.txt", 69, sink, 0, &bytes,
                      &err_code, err_msg, sizeof err_msg);
    CHECK(rc == -1, "get-silent rc=%d", rc);
    CHECK(rrq_count == 6, "get-silent rrq_count=%u (1 + 5 retries expected)", rrq_count);

    /* 5. upload, ACK for block 1 lost once (DATA 1 retransmitted, must
     *    not be appended twice) */
    sim_reset();
    mode = MODE_PUT;
    drop_ack_block = 1;
    rc = net_tftp_put(server_ip, "up.bin", 69, pattern, sizeof pattern,
                      &bytes, &err_code, err_msg, sizeof err_msg);
    CHECK(rc == 0, "put rc=%d", rc);
    CHECK(bytes == sizeof pattern, "put bytes=%u", (unsigned)bytes);
    CHECK(received_len == sizeof pattern &&
          memcmp(received, pattern, sizeof pattern) == 0,
          "put content mismatch (len %u)", (unsigned)received_len);

    /* 6. empty upload: one empty DATA block terminates it */
    sim_reset();
    mode = MODE_PUT;
    rc = net_tftp_put(server_ip, "empty", 69, pattern, 0,
                      &bytes, &err_code, err_msg, sizeof err_msg);
    CHECK(rc == 0, "put-empty rc=%d", rc);
    CHECK(bytes == 0 && received_len == 0, "put-empty bytes=%u got=%u",
          (unsigned)bytes, (unsigned)received_len);

    /* 7. server ERROR answers the WRQ */
    sim_reset();
    mode = MODE_ERROR;
    rc = net_tftp_put(server_ip, "up.bin", 69, pattern, 10,
                      &bytes, &err_code, err_msg, sizeof err_msg);
    CHECK(rc == -2, "put-error rc=%d", rc);
    CHECK(err_code == 2, "put-error code=%u", err_code);
    CHECK(strcmp(err_msg, "Access violation") == 0, "put-error msg='%s'", err_msg);

    /* 8. overlong filename rejected before anything is sent */
    sim_reset();
    char long_name[200];
    memset(long_name, 'a', sizeof long_name - 1);
    long_name[sizeof long_name - 1] = 0;
    rc = net_tftp_get(server_ip, long_name, 69, sink, 0, &bytes,
                      &err_code, err_msg, sizeof err_msg);
    CHECK(rc == -3, "get-long-name rc=%d", rc);
    CHECK(rrq_count == 0, "get-long-name sent an RRQ anyway");

    CHECK(bad_csum == 0, "%u outgoing frame(s) with a bad checksum", bad_csum);

    if (failures) {
        printf("tftp simulation: %d failure(s)\n", failures);
        return 1;
    }
    printf("tftp simulation: all checks passed\n");
    return 0;
}
