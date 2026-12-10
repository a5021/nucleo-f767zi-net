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

#endif
