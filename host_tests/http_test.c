/* Host simulation of the HTTP client (net_http_get over the TCP client):
 * the eth_* stubs answer synchronously as a virtual HTTP server on a
 * virtual wire. The server captures the request, then queues its response
 * in small segments followed by FIN (or RST), so the client's stream
 * reassembly and status parsing are exercised end to end. */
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
#define SRV_PORT 8080u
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

static uint8_t last_tx[1600];
static uint32_t last_tx_len;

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

/* ---- virtual HTTP server ------------------------------------------- */
enum { SRV_NORMAL, SRV_REFUSE, SRV_SILENT };
static int srv_mode;
static int syn_count;
static uint32_t resp_chunk;
static int rst_after_first;
static const uint8_t *resp;
static uint32_t resp_len;

static uint8_t req_buf[1024];
static uint32_t req_len;
static int responded;
static int srv_fin_sent;
static uint32_t srv_seq;

static int req_complete(void)
{
    for (uint32_t i = 0; i + 3u < req_len; i++)
        if (req_buf[i] == '\r' && req_buf[i + 1] == '\n' &&
            req_buf[i + 2] == '\r' && req_buf[i + 3] == '\n')
            return 1;
    return 0;
}

static void srv_respond(uint32_t cli_next)
{
    uint32_t off = 0;
    int first = 1;
    while (off < resp_len) {
        uint32_t n = resp_len - off > resp_chunk ? resp_chunk : resp_len - off;
        queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x18 /* PSH|ACK */,
                  resp + off, n);
        srv_seq += n;
        off += n;
        if (first && rst_after_first) {
            queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x14 /* RST|ACK */, 0, 0);
            srv_fin_sent = 1;
            return;
        }
        first = 0;
    }
    queue_tcp(SRV_PORT, cli_sport, srv_seq, cli_next, 0x11 /* FIN|ACK */, 0, 0);
    srv_seq++;
    srv_fin_sent = 1;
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
        srv_seq = 0x60000000u + (uint32_t)syn_count * 0x1000u + 1u;
        queue_tcp(SRV_PORT, cli_sport, srv_seq - 1u, seq + 1u, 0x12 /* SYN|ACK */,
                  0, 0);
        return;
    }
    if (flags & 0x04)                /* RST */
        return;
    if (flags & 0x01) {              /* FIN */
        queue_tcp(SRV_PORT, cli_sport, srv_seq, 0, 0x10 /* ACK */, 0, 0);
        return;
    }
    if (dlen) {
        if (req_len + dlen <= sizeof req_buf) {
            memcpy(req_buf + req_len, data, dlen);
            req_len += dlen;
        }
        queue_tcp(SRV_PORT, cli_sport, srv_seq, seq + dlen, 0x10 /* ACK */, 0, 0);
        if (!responded && req_complete()) {
            responded = 1;
            srv_respond(seq + dlen);
        }
        return;
    }
    /* pure ACK: nothing to do, the response was queued in full */
}

int eth_send(const void *frame, uint32_t len)
{
    if (!tc_frame_csum_ok((const uint8_t *)frame, len))
        bad_csum++;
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

static uint8_t resp200[] =
    "HTTP/1.0 200 OK\r\n"
    "Content-Type: text/plain\r\n"
    "Content-Length: 27\r\n"
    "\r\n"
    "Hello from the virtual srv\n";
static uint8_t resp404[] =
    "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";

static const char *want_req =
    "GET /index.html?a=1 HTTP/1.0\r\n"
    "Host: 192.168.1.99:8080\r\n"
    "User-Agent: f767-console\r\n"
    "Connection: close\r\n"
    "\r\n";

static void sim_reset(void)
{
    rx_head = rx_tail = 0;
    g_ms = 0;
    srv_mode = SRV_NORMAL;
    syn_count = 0;
    resp_chunk = 5;
    rst_after_first = 0;
    resp = resp200;
    resp_len = (uint32_t)strlen((const char *)resp200);
    req_len = 0;
    responded = 0;
    srv_fin_sent = 0;
    srv_seq = 0;
    memset(req_buf, 0, sizeof req_buf);
    net_init();
}

static uint8_t got_buf[4096];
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

int main(void)
{
    uint32_t bytes;
    unsigned status;
    int rc;

    /* 1. 200 with headers and body arriving in 5-byte segments */
    sim_reset();
    got_len = got_calls = 0;
    rc = net_http_get(server_ip, SRV_PORT, "/index.html?a=1", sink, 0,
                      &bytes, &status, 2000);
    CHECK(rc == 0, "200 rc=%d", rc);
    CHECK(status == 200, "200 status=%u", status);
    CHECK(bytes == resp_len && got_len == resp_len,
          "200 bytes=%u got=%u want=%u", (unsigned)bytes, (unsigned)got_len,
          (unsigned)resp_len);
    CHECK(got_len == resp_len && memcmp(got_buf, resp200, resp_len) == 0,
          "200 content mismatch");
    CHECK(req_len == strlen(want_req) &&
          memcmp(req_buf, want_req, req_len) == 0,
          "request mismatch (len %u): '%.*s'", (unsigned)req_len,
          (int)req_len, (char *)req_buf);
    CHECK(got_calls == (resp_len + 4u) / 5u, "200 sink calls=%u", got_calls);

    /* 2. 404 status is parsed */
    sim_reset();
    got_len = 0;
    resp = resp404;
    resp_len = (uint32_t)strlen((const char *)resp404);
    resp_chunk = 8;
    rc = net_http_get(server_ip, SRV_PORT, "/nope", sink, 0, &bytes, &status, 2000);
    CHECK(rc == 0, "404 rc=%d", rc);
    CHECK(status == 404, "404 status=%u", status);
    CHECK(got_len == resp_len && memcmp(got_buf, resp404, resp_len) == 0,
          "404 content mismatch");

    /* 3. refused (RST) */
    sim_reset();
    srv_mode = SRV_REFUSE;
    rc = net_http_get(server_ip, SRV_PORT, "/", sink, 0, &bytes, &status, 2000);
    CHECK(rc == 1, "refused rc=%d", rc);

    /* 4. silent server: SYN + 5 retries */
    sim_reset();
    srv_mode = SRV_SILENT;
    rc = net_http_get(server_ip, SRV_PORT, "/", sink, 0, &bytes, &status, 2000);
    CHECK(rc == -1, "silent rc=%d", rc);
    CHECK(syn_count == 6, "silent syn_count=%d", syn_count);

    /* 5. reset in the middle of the response */
    sim_reset();
    got_len = 0;
    rst_after_first = 1;
    resp_chunk = 16;                 /* first segment carries the status line */
    rc = net_http_get(server_ip, SRV_PORT, "/index.html?a=1", sink, 0,
                      &bytes, &status, 2000);
    CHECK(rc == 2, "rst-mid rc=%d", rc);
    CHECK(bytes == resp_chunk && got_len == resp_chunk,
          "rst-mid bytes=%u got=%u", (unsigned)bytes, (unsigned)got_len);
    CHECK(status == 200, "rst-mid status=%u", status);

    /* 6. bad paths are rejected before any packet is sent */
    sim_reset();
    rc = net_http_get(server_ip, SRV_PORT, "no-slash", sink, 0,
                      &bytes, &status, 2000);
    CHECK(rc == -3, "bad-path rc=%d", rc);
    rc = net_http_get(server_ip, SRV_PORT, "/has space", sink, 0,
                      &bytes, &status, 2000);
    CHECK(rc == -3, "space-path rc=%d", rc);
    rc = net_http_get(server_ip, SRV_PORT, "/crlf\r\nX: y", sink, 0,
                      &bytes, &status, 2000);
    CHECK(rc == -3, "crlf-path rc=%d", rc);
    CHECK(syn_count == 0, "bad-path sent %d SYNs", syn_count);

    CHECK(bad_csum == 0, "%u outgoing frame(s) with a bad checksum", bad_csum);

    if (failures) {
        printf("http simulation: %d failure(s)\n", failures);
        return 1;
    }
    printf("http simulation: all checks passed\n");
    return 0;
}
