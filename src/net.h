#ifndef NET_H
#define NET_H

#include <stdint.h>

void net_init(void);
void net_set_ip(const uint8_t ip[4]);
const uint8_t *net_ip(void);
const uint8_t *net_mac(void);
uint32_t net_counters(uint32_t *arp, uint32_t *icmp, uint32_t *other);
void net_poll(void);

/* Send one ICMP echo request; 0 on reply, -1 on no reply. */
int net_ping(const uint8_t ip[4], uint16_t seq, uint32_t timeout_ms, uint32_t *rtt_ms);

/* One traceroute probe: ICMP echo request to dst with the given TTL.
 * A router answers with ICMP time-exceeded, the destination with an echo
 * reply. 0 = an answer arrived (hop[] = who answered, *reached = 1 when
 * it was dst itself), -1 = timeout. */
int net_trace_hop(const uint8_t dst[4], uint16_t seq, uint8_t ttl,
                  uint32_t timeout_ms, uint8_t hop[4], int *reached,
                  uint32_t *rtt_ms);

/* Open a TCP connection with a SYN, then close it at once. 0 = open
 * (SYN-ACK), 1 = refused (RST), -1 = no answer. */
int net_tcping(const uint8_t ip[4], uint16_t port, uint32_t timeout_ms, uint32_t *rtt_ms);

/* UDP throughput test: send one datagram, or count datagrams arriving on
 * a local port for duration_ms (returns the elapsed time). */
int net_udp_send(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                 const void *payload, uint32_t len);
uint32_t net_udp_count(uint16_t port, uint32_t duration_ms,
                       uint32_t *frames, uint32_t *bytes);

/* Listen for UDP datagrams to a local port for duration_ms (answers ARP
 * and ICMP echo meanwhile); each datagram goes to sink. Returns count. */
typedef void (*net_udp_sink)(const uint8_t src[4], uint16_t sport,
                             const uint8_t *data, uint32_t len, void *ctx);
uint32_t net_udp_listen(uint16_t port, uint32_t duration_ms,
                        net_udp_sink sink, void *ctx);

/* Wait up to duration_ms for an LLDP frame (VLAN tag allowed). Copies the
 * whole frame into buf; returns its length, 0 if none arrived. */
int net_lldp_wait(uint32_t duration_ms, uint8_t *buf, uint32_t maxlen);

/* Parsed LLDPDU TLVs; pointers point into the frame buffer. */
struct net_lldp_info {
    unsigned vlan;
    const uint8_t *chassis;    unsigned chassis_len;
    const uint8_t *port;       unsigned port_len;
    const uint8_t *port_desc;  unsigned port_desc_len;
    const uint8_t *system;     unsigned system_len;
    const uint8_t *sys_desc;   unsigned sys_desc_len;
    const uint8_t *mgmt;       unsigned mgmt_len;
    unsigned ttl;
    unsigned tlvs;
    int end_seen;
};
/* Parse a frame as returned by net_lldp_wait: checks the ethertype
 * (direct or behind one 802.1Q tag) and walks the TLVs until the end TLV.
 * Returns 0 for a complete LLDPDU, -1 if truncated or malformed. */
int net_lldp_parse(const uint8_t *frame, uint32_t len,
                   struct net_lldp_info *out);

/* ARP scan: request count consecutive addresses from first, then collect
 * replies for wait_ms. Fills out[] with at most max hosts, returns count. */
struct net_arp_entry {
    uint8_t ip[4];
    uint8_t mac[6];
};
struct net_arp_show {
    uint8_t ip[4];
    uint8_t mac[6];
    uint32_t ttl_ms;
};
/* Snapshot of the live ARP cache (up to max entries); returns count. */
unsigned net_arp_table(struct net_arp_show *out, unsigned max);

int net_arpscan(const uint8_t first[4], unsigned count, uint32_t wait_ms,
                struct net_arp_entry *out, unsigned max);

/* Wake-on-LAN: send count magic packets (6 x 0xFF + 16 x MAC) as UDP to
 * dst:port. Use 255.255.255.255 or the subnet broadcast. Returns how many
 * went out. */
int net_wol(const uint8_t mac[6], const uint8_t dst[4], uint16_t port,
            unsigned count);

/* Resolve name to an IPv4 address through a DNS server (UDP port 53).
 * 0 = resolved, -1 = no answer / no A record, -2 = name too long. */
int net_dns_a(const uint8_t server[4], const char *name, uint8_t out[4],
              uint32_t timeout_ms, uint16_t *id_out, uint16_t dport);

/* SNTP: ask server for the time (UDP port 123). Returns the UTC Unix time
 * in unix_out and the elapsed time in rtt_ms. 0 = ok, -1 = no answer. */
int net_sntp(const uint8_t server[4], uint32_t *unix_out, uint32_t *rtt_ms,
             uint32_t timeout_ms);

const uint8_t *net_mask(void);
const uint8_t *net_gateway(void);
const uint8_t *net_dns(void);
void net_set_mask(const uint8_t m[4]);
void net_set_gateway(const uint8_t gw[4]);
void net_set_dns(const uint8_t dns[4]);

/* A lease obtained over DHCP (UDP 68 -> 67). */
struct net_dhcp_lease {
    uint8_t ip[4];
    uint8_t mask[4];
    uint8_t gw[4];
    uint8_t dns[4];
    uint32_t seconds;
};

/* Run DISCOVER/REQUEST. 0 = ok and lease filled, -1 = no offer,
 * -2 = server NAK, -3 = offer but no ACK. Does not apply the lease. */
int net_dhcp(struct net_dhcp_lease *lease, uint32_t timeout_ms);

/* Minimal active-open TCP client: one connection at a time, 512-byte
 * segments, stop-and-wait (one unacknowledged segment), local ports from 5303.
 * The peer's source MAC is learned once in net_tcp_open. */
typedef void (*net_tcp_sink)(const uint8_t *data, uint32_t len, void *ctx);

#define NET_TCP_CLOSED   0
#define NET_TCP_SYN_SENT 1
#define NET_TCP_OPEN     2
#define NET_TCP_PEER_FIN 3
#define NET_TCP_RESET    4

struct net_tcp {
    uint8_t  ip[4];
    uint16_t sport, dport;
    uint32_t seq;        /* next byte we will send */
    uint32_t ack;        /* next byte we expect from the peer */
    uint32_t snd_acked;  /* highest ACK received from the peer */
    uint32_t snd_max;    /* highest SEQ sent (bounds valid ACKs) */
    uint32_t rx_total;   /* bytes delivered to the sink so far */
    int      state;
};

/* 0 = open, 1 = refused (RST), -1 = no answer. */
int net_tcp_open(struct net_tcp *c, const uint8_t ip[4], uint16_t port,
                 uint32_t timeout_ms);
/* 0 = acked, -1 = timeout, -2 = closed or reset. Data arriving while we
 * wait for an ACK is delivered to sink. */
int net_tcp_send(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                 const void *data, uint32_t len, uint32_t timeout_ms);
/* Bulk send with a small 4 KB window (up to 8 x 512-byte segments in
 * flight). Intended for throughput tests; same return values as send. */
int net_tcp_send_bulk(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                      const void *data, uint32_t len, uint32_t timeout_ms);
/* Wait until rx_total reaches want or the peer closes: 0 = reached,
 * 1 = peer FIN early, 2 = reset, -1 = timeout. */
int net_tcp_recv(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                 uint32_t want, uint32_t timeout_ms);
/* Receive for up to duration_ms or until the peer closes:
 * 0 = peer closed, 1 = duration elapsed, 2 = reset. */
int net_tcp_recv_for(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                     uint32_t duration_ms);
void net_tcp_close(struct net_tcp *c, uint32_t timeout_ms);
/* Wait for a TCP connection on port for duration_ms; echo the connection
 * in the background from net_poll() until duration_ms expires.
 * Returns 0 when started, -1 when busy or no free socket. */
int net_tcp_echo_bg(uint16_t port, uint32_t duration_ms);
/* Bind a background UDP listener port for duration_ms (datagrams are
 * counted and their peer recorded; netstat shows the socket). */
int net_udp_listen_bg(uint16_t port, uint32_t duration_ms);

/* Socket table snapshot for netstat. */
#define NET_SOCK_PROTO_TCP 6u
#define NET_SOCK_PROTO_UDP 17u
#define NET_SOCK_STATE_LISTEN 1u
#define NET_SOCK_STATE_ESTABLISHED 2u
#define NET_SOCK_STATE_UDP 3u
struct net_sock_info {
    uint8_t proto;
    uint8_t state;
    uint8_t rip[4];
    uint16_t lport, rport;
    uint32_t rx_bytes, tx_bytes;
    uint32_t ttl_ms;
};
unsigned net_sock_table(struct net_sock_info *out, unsigned max);

/* Read until the peer closes (FIN). 0 = closed in order, 2 = reset,
 * -1 = timeout. Needed when the length is not known in advance. */
int net_tcp_recv_all(struct net_tcp *c, net_tcp_sink sink, void *ctx,
                     uint32_t timeout_ms);
/* Minimal passive TCP echo server: listens on port for up to duration_ms,
 * serves one connection (echoes what it receives, closes on FIN).
 * Returns 1 when a connection was served, 0 otherwise. */
int net_tcp_echo_srv(uint16_t port, uint32_t duration_ms,
                     net_tcp_sink sink, void *ctx, uint32_t *bytes_out);

/* One-shot echo round-trip: open, send payload, read len bytes back into
 * sink, close. 0 = full echo, 1 = refused, 2 = short echo / closed,
 * -1 = timeout, -3 = bad argument. echoed_out = bytes delivered. */
int net_tcpecho(const uint8_t server[4], uint16_t port,
                const void *payload, uint32_t len, net_tcp_sink sink,
                void *ctx, uint32_t *echoed_out, uint32_t timeout_ms);

/* HTTP/1.0 GET over the TCP client: sends "GET path HTTP/1.0" with
 * Host and Connection: close, hands the whole response (headers and
 * body) to sink and reads until the server closes. status_out receives
 * the 3-digit code parsed from the status line, 0 if it was not there.
 * 0 = ok, 1 = refused, 2 = reset or cut short, -1 = timeout,
 * -3 = bad path or request too long. */
int net_http_get(const uint8_t server[4], uint16_t port, const char *path,
                 net_tcp_sink sink, void *ctx, uint32_t *bytes_out,
                 unsigned *status_out, uint32_t timeout_ms);
/* HTTP/1.0 POST of a text body (at most 512 bytes); response as for GET. */
int net_http_post(const uint8_t server[4], uint16_t port, const char *path,
                  const void *body, uint32_t blen, net_tcp_sink sink,
                  void *ctx, uint32_t *bytes_out, unsigned *status_out,
                  uint32_t timeout_ms);

/* TFTP (RFC 1350, octet mode, 512-byte blocks, no options).
 * get: sink() receives each DATA payload in order, ctx passed through.
 * put: src[0..len) is uploaded; a len that is a multiple of 512 (0
 * included) gets a final empty DATA block, as the RFC requires.
 * The server's transfer port is learned from its first reply, and later
 * packets must come from that port. Per-block timeout is 2 s with 5
 * retries. Return 0 = ok, -1 = timeout, -2 = server ERROR (err_code and
 * err_msg filled when given), -3 = bad argument. bytes_out may be 0. */
int net_tftp_get(const uint8_t server[4], const char *filename, uint16_t dport,
                 void (*sink)(const uint8_t *data, uint32_t len, void *ctx),
                 void *ctx, uint32_t *bytes_out,
                 uint16_t *err_code, char *err_msg, uint32_t err_cap);
int net_tftp_put(const uint8_t server[4], const char *filename, uint16_t dport,
                 const uint8_t *src, uint32_t len, uint32_t *bytes_out,
                 uint16_t *err_code, char *err_msg, uint32_t err_cap);

#endif
