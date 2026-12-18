/* Checksum verifier for frames captured by the host-test stubs: the IPv4
 * header, and ICMP / TCP / UDP (with pseudo-header; UDP checksum 0 means
 * "not computed" and is accepted) must sum to 0xFFFF. */
#ifndef CSUM_CHECK_H
#define CSUM_CHECK_H

#include <stdint.h>

static uint16_t tc_rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t tc_raw16(const uint8_t *p, uint32_t n, uint32_t s)
{
    while (n > 1u) {
        s += tc_rd16(p);
        p += 2;
        n -= 2;
    }
    if (n)
        s += (uint32_t)p[0] << 8;
    return s;
}

static uint16_t tc_fold(uint32_t s)
{
    while (s >> 16)
        s = (s & 0xFFFFu) + (s >> 16);
    return (uint16_t)s;
}

static int tc_frame_csum_ok(const uint8_t *f, uint32_t len)
{
    if (len < 14u + 20u || tc_rd16(f + 12) != 0x0800u)
        return 1;                      /* not IPv4 inside an Ethernet frame */
    const uint8_t *ip = f + 14;
    uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
    if (ihl < 20u || 14u + ihl > len || (ip[0] >> 4) != 4u)
        return 0;
    if (tc_fold(tc_raw16(ip, ihl, 0)) != 0xFFFFu)
        return 0;
    if (tc_rd16(ip + 6) & 0x3FFFu)
        return 1;                      /* fragmented: L4 checksum scope */
    uint32_t tot = tc_rd16(ip + 2);
    if (tot < ihl || 14u + tot > len)
        return 0;
    uint32_t l4 = tot - ihl;
    const uint8_t *p = ip + ihl;
    if (ip[9] == 1u) {                 /* ICMP */
        if (l4 < 8u)
            return 0;
        return tc_fold(tc_raw16(p, l4, 0)) == 0xFFFFu;
    }
    if (ip[9] == 17u) {                /* UDP */
        if (l4 < 8u)
            return 0;
        if (p[6] == 0 && p[7] == 0)
            return 1;                  /* checksum omitted (legal in IPv4) */
        uint32_t s = tc_raw16(ip + 12, 8u, 0) + 17u + l4;
        return tc_fold(tc_raw16(p, l4, s)) == 0xFFFFu;
    }
    if (ip[9] == 6u) {                 /* TCP */
        if (l4 < 20u)
            return 0;
        uint32_t s = tc_raw16(ip + 12, 8u, 0) + 6u + l4;
        return tc_fold(tc_raw16(p, l4, s)) == 0xFFFFu;
    }
    return 1;                          /* other protocols: header only */
}

#endif
