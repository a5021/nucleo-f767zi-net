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

/* Open a TCP connection with a SYN, then close it at once. 0 = open
 * (SYN-ACK), 1 = refused (RST), -1 = no answer. */
int net_tcping(const uint8_t ip[4], uint16_t port, uint32_t timeout_ms, uint32_t *rtt_ms);

/* UDP throughput test: send one datagram, or count datagrams arriving on
 * a local port for duration_ms (returns the elapsed time). */
int net_udp_send(const uint8_t ip[4], uint16_t sport, uint16_t dport,
                 const void *payload, uint32_t len);
uint32_t net_udp_count(uint16_t port, uint32_t duration_ms,
                       uint32_t *frames, uint32_t *bytes);

/* Wait up to duration_ms for an LLDP frame (VLAN tag allowed). Copies the
 * whole frame into buf; returns its length, 0 if none arrived. */
int net_lldp_wait(uint32_t duration_ms, uint8_t *buf, uint32_t maxlen);

/* ARP scan: request count consecutive addresses from first, then collect
 * replies for wait_ms. Fills out[] with at most max hosts, returns count. */
struct net_arp_entry {
    uint8_t ip[4];
    uint8_t mac[6];
};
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
