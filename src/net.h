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

#endif
