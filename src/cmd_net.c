#include <stdint.h>
#include "cmd.h"
#include "bsp.h"
#include "regs.h"
#include "mdio.h"
#include "eth.h"
#include "net.h"
#include "util.h"

#define MAC_BASE 0x40028000u
#define MAC_CONFIG_LM (1u << 12)

static const char *reg_name(unsigned r)
{
    static const char *names[32] = {
        [0] = "BMCR", [1] = "BMSR", [2] = "PHYID1", [3] = "PHYID2",
        [4] = "AUTONEG_ADV", [5] = "AUTONEG_LPA", [6] = "AUTONEG_EXP",
        [17] = "MODE_CTRL", [18] = "SPECIAL_MODES", [24] = "TDR_PATTERN",
        [25] = "TDR_CTRL", [26] = "SYM_ERR_CNT", [27] = "SPEC_STS",
        [28] = "CABLE_LEN", [29] = "INTR_SRC", [30] = "INTR_MASK",
        [31] = "SPEC_CTRL_STS",
    };
    return (r < 32 && names[r]) ? names[r] : "";
}

static void phy_dump(void)
{
    for (unsigned r = 0; r < 32; r++) {
        uint16_t v = mdio_read(0, r);
        uart_printf("%02u %04x %s\r\n", r, v, reg_name(r));
    }
}

static int hexarg(const char *s, unsigned *out)
{
    unsigned v = 0;
    int n = 0;
    while (*s) {
        unsigned d;
        if (*s >= '0' && *s <= '9')
            d = (unsigned)(*s - '0');
        else if (*s >= 'a' && *s <= 'f')
            d = 10u + (unsigned)(*s - 'a');
        else if (*s >= 'A' && *s <= 'F')
            d = 10u + (unsigned)(*s - 'A');
        else
            return -1;
        v = (v << 4) | d;
        s++;
        n++;
    }
    *out = v;
    return n ? 0 : -1;
}

static uint16_t mmd_read(unsigned devad, uint16_t addr)
{
    mdio_write(0, 13, (uint16_t)(devad & 0x1Fu));             /* function=addr */
    mdio_write(0, 14, addr);
    mdio_write(0, 13, (uint16_t)(0x4000u | (devad & 0x1Fu))); /* function=data */
    return mdio_read(0, 14);
}

static void mmd_write(unsigned devad, uint16_t addr, uint16_t val)
{
    mdio_write(0, 13, (uint16_t)(devad & 0x1Fu));
    mdio_write(0, 14, addr);
    mdio_write(0, 13, (uint16_t)(0x4000u | (devad & 0x1Fu)));
    mdio_write(0, 14, val);
}

static void phy_scan(void)
{
    for (unsigned p = 0; p < 8; p++) {
        uint16_t id1 = mdio_read(p, 2), id2 = mdio_read(p, 3);
        int alive = (id1 != 0xFFFFu && id1 != 0x0000u);
        uart_printf("phy%u id %04x:%04x%s\r\n", p, id1, id2,
                    alive ? "  <- responds" : "");
    }
}

/* LAN8742A TDR cable diagnostics (datasheet 3.8.9.1). Auto-negotiation
   and auto-MDIX must be off and the PHY forced to 100M full duplex
   before the test starts; an active link drops while it runs. The 8-bit
   channel length is metres of electrical length, scaled by the "unknown
   cable" propagation constant (Table 3-8): 0.769 open, 0.793 short.
   Only open and short faults have a valid length. */
static const char *tdr_kind(unsigned t)
{
    static const char *k[4] = { "no echo (matched)", "short", "open", "matched" };
    return k[t & 3u];
}

int cmd_tdr(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    mdio_init();
    uint16_t ssi = mdio_read(0, 27);

    /* Errata Module 1: functional revision A reports "open" for a
       properly terminated cable. These MMD writes restore the Match
       condition. Fixed in revision B, harmless there. Do NOT write the
       TDR pattern register (24) here: on this part that write wedges the
       MDIO interface until the PHY is reset, every register then reads
       0xffff. */
    mmd_write(30, 0x0B, 0x0249);
    mmd_write(30, 0x0C, 0x0132);

    /* TDR requires forced 100M full duplex with autoneg off. */
    mdio_write(0, 0, 0x2100);
    uart_puts("tdr: 100M full, autoneg off, link drops during the test\r\n");

    for (unsigned pair = 0; pair < 2; pair++) {
        static const char *pn[2] = { "TX pair (MDI)", "RX pair (MDIX)" };

        /* AMDIXCTRL = 1 disables auto-MDIX, CH_SELECT picks the pair. */
        mdio_write(0, 27, (uint16_t)(0x8000u | (pair ? 0x2000u : 0u)));
        mdio_write(0, 25, 0x8000);       /* TDR enable (datasheet 3.8.9.1) */

        uint32_t t0 = g_ms;
        uint16_t v = 0;
        for (;;) {
            v = mdio_read(0, 25);
            if (v & 0x0100u)             /* TDR Channel Status */
                break;
            if (g_ms - t0 > 2000u) {
                /* This part never sets channel status: register 25 does not
                   implement the TDR controls, so a cable length cannot be
                   measured here. Try the other pair once, then stop. */
                uart_printf("  %s: no TDR result, the PHY never sets channel "
                            "status (reg 25 reads %04x)\r\n", pn[pair], v);
                break;
            }
        }
        if (!(v & 0x0100u)) {
            if (!pair)
                continue;
            break;
        }

        unsigned kind = (v >> 9) & 3u;
        unsigned code = v & 0xFFu;
        uart_printf("  %s: %s", pn[pair], tdr_kind(kind));
        if (kind == 1u || kind == 2u) {
            if (code == 0) {
                uart_puts(", length code 0 (below TDR resolution)");
            } else {
                unsigned p = (kind == 1u) ? 793u : 769u;
                unsigned tenths = (code * p + 50u) / 100u;
                uart_printf(", length code %u, about %u.%u m",
                            code, tenths / 10u, tenths % 10u);
            }
        }
        uart_puts("\r\n");
    }

    mdio_write(0, 27, ssi);              /* restore auto-MDIX */
    uart_puts("tdr: done\r\n");
    return 0;
}

/* Measure the RMII REF_CLK on PA1. PA1 is ETH_REF_CLK (AF11) in normal
   operation; it is also TIM2_CH2 (AF1), so TIM2 is put in external clock
   mode 1 and simply counts the incoming edges. The pin is switched back
   afterwards, but the MAC loses its clock while measuring - run `reset`
   once done. */
int cmd_mii(int argc, char **argv)
{
    mdio_init();

    if (argc >= 2 && argv[1][0] == 's' && argv[1][1] == 0) {
        phy_scan();
        return 0;
    }
    if (argc >= 3 && argv[1][0] == 'm') {
        unsigned dev = 30, addr = 0;
        if (argc < 4 || hexarg(argv[2], &dev) || hexarg(argv[3], &addr)) {
            uart_puts("usage: mii m <dev> <addr>\r\n");
            return 1;
        }
        uart_printf("mmd%u[%u] = %04x\r\n", dev, addr, mmd_read(dev, (uint16_t)addr));
        return 0;
    }

    if (argc < 2) {
        uint16_t id1 = mdio_read(0, 2), id2 = mdio_read(0, 3);
        uint16_t bmsr = mdio_read(0, 1), bmcr = mdio_read(0, 0);
        uint16_t sts = mdio_read(0, 31);
        const char *speed = "n/a";
        switch ((sts >> 2) & 7u) { /* HCDSPEED */
        case 1: speed = "10M half";  break;
        case 5: speed = "10M full";  break;
        case 2: speed = "100M half"; break;
        case 6: speed = "100M full"; break;
        default: break;
        }
        uart_printf("phy0 id %04x:%04x %s\r\n", id1, id2,
                    (id1 == 0x0007u && (id2 & 0xFFF0u) == 0xC130u)
                        ? "LAN8742A" : "unknown");
        uart_printf("link %s, aneg %s, hcdspeed %s (bmcr %04x reg31 %04x)\r\n",
                    (bmsr & 0x0004u) ? "up" : "down",
                    (sts & 0x1000u) ? "done" : "not done", speed, bmcr, sts);
        phy_dump();
        return 0;
    }

    if (argv[1][0] == 'w') { /* mii w <reg> <value> */
        if (argc < 4) {
            uart_puts("usage: mii w <reg> <value>\r\n");
            return 1;
        }
        unsigned reg = 0, val = 0;
        for (const char *p = argv[2]; *p; p++) {
            unsigned d;
            if (*p >= '0' && *p <= '9')
                d = (unsigned)(*p - '0');
            else if (*p >= 'a' && *p <= 'f')
                d = 10u + (unsigned)(*p - 'a');
            else if (*p >= 'A' && *p <= 'F')
                d = 10u + (unsigned)(*p - 'A');
            else {
                uart_puts("bad reg\r\n");
                return 1;
            }
            reg = (reg << 4) | d;
        }
        if (reg > 31) {
            uart_puts("reg 0..31\r\n");
            return 1;
        }
        for (const char *p = argv[3]; *p; p++) {
            unsigned d;
            if (*p >= '0' && *p <= '9')
                d = (unsigned)(*p - '0');
            else if (*p >= 'a' && *p <= 'f')
                d = 10u + (unsigned)(*p - 'a');
            else if (*p >= 'A' && *p <= 'F')
                d = 10u + (unsigned)(*p - 'A');
            else {
                uart_puts("bad value\r\n");
                return 1;
            }
            val = (val << 4) | d;
        }
        mdio_write(0, reg, (uint16_t)val);
        uart_printf("wrote %04x to reg %u -> %04x\r\n", val, reg,
                    mdio_read(0, reg));
        return 0;
    }

    unsigned reg = 0;
    for (const char *p = argv[1]; *p; p++) {
        unsigned d;
        if (*p >= '0' && *p <= '9')
            d = (unsigned)(*p - '0');
        else if (*p >= 'a' && *p <= 'f')
            d = 10u + (unsigned)(*p - 'a');
        else if (*p >= 'A' && *p <= 'F')
            d = 10u + (unsigned)(*p - 'A');
        else {
            uart_puts("bad reg\r\n");
            return 1;
        }
        reg = (reg << 4) | d;
    }
    if (reg > 31) {
        uart_puts("reg 0..31\r\n");
        return 1;
    }
    uart_printf("%02u %04x %s\r\n", reg, mdio_read(0, reg), reg_name(reg));
    return 0;
}

static int parse_ip(const char *s, uint8_t out[4])
{
    for (int part = 0; part < 4; part++) {
        unsigned v = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10u + (unsigned)(*s - '0');
            s++;
            if (++digits > 3 || v > 255u)
                return -1;
        }
        if (!digits)
            return -1;
        out[part] = (uint8_t)v;
        if (part < 3) {
            if (*s != '.')
                return -1;
            s++;
        }
    }
    return *s ? -1 : 0;
}

/* Resolve an IPv4 literal or a host name through the configured DNS server
 * (dns, else gateway, else the first host of the subnet). Prints the
 * resolved address when a name had to be looked up. */
static int parse_host(const char *s, uint8_t out[4])
{
    if (parse_ip(s, out) == 0)
        return 0;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    uint8_t srv[4];
    const uint8_t *d = net_dns();
    const uint8_t *g = net_gateway();
    const uint8_t *me = net_ip();
    if (d[0] | d[1] | d[2] | d[3]) {
        for (int i = 0; i < 4; i++)
            srv[i] = d[i];
    } else if (g[0] | g[1] | g[2] | g[3]) {
        for (int i = 0; i < 4; i++)
            srv[i] = g[i];
    } else {
        for (int i = 0; i < 4; i++)
            srv[i] = me[i];
        srv[3] = 1u;
    }

    uint16_t id = 0;
    if (net_dns_a(srv, s, out, 2000u, &id, 53u) != 0)
        return -1;
    uart_printf("%s is %u.%u.%u.%u (dns %u.%u.%u.%u)\r\n", s,
                out[0], out[1], out[2], out[3],
                srv[0], srv[1], srv[2], srv[3]);
    return 0;
}

int cmd_ping(int argc, char **argv)
{
    uint8_t ip[4];
    if (argc < 2 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: ping host [count]\r\n");
        return 1;
    }

    unsigned count = 4;
    if (argc >= 3) {
        count = 0;
        for (const char *p = argv[2]; *p >= '0' && *p <= '9'; p++)
            count = count * 10u + (unsigned)(*p - '0');
        if (count == 0)
            count = 4;
        if (count > 100)
            count = 100;
    }

    unsigned ok = 0;
    uint32_t best = 0xFFFFFFFFu, worst = 0, sum = 0;

    for (unsigned i = 1; i <= count; i++) {
        uint32_t rtt = 0;
        int replied = 0;
        /* The first request of a session is regularly dropped by the peer
           (its ARP entry for us is stale), so retry once before calling it
           lost. Reported RTT is the one of the successful attempt. */
        for (int attempt = 0; attempt < 2 && !replied; attempt++)
            replied = (net_ping(ip, (uint16_t)i, 1000u, &rtt) == 0);

        if (replied) {
            ok++;
            sum += rtt;
            if (rtt < best) best = rtt;
            if (rtt > worst) worst = rtt;
            uart_printf("reply from %u.%u.%u.%u seq %u time %u ms\r\n",
                        ip[0], ip[1], ip[2], ip[3], i, (unsigned)rtt);
        } else {
            uart_printf("timeout seq %u\r\n", i);
        }
    }

    uart_printf("ping %u.%u.%u.%u: %u/%u, loss %u%%",
                ip[0], ip[1], ip[2], ip[3], ok, count,
                (unsigned)(100u * (count - ok) / count));
    if (ok)
        uart_printf(", rtt min %u avg %u max %u ms",
                    (unsigned)best, (unsigned)(sum / ok), (unsigned)worst);
    uart_puts("\r\n");
    return ok ? 0 : 1;
}

int cmd_tcping(int argc, char **argv)
{
    uint8_t ip[4];
    if (argc < 3 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: tcping host port [count]\r\n");
        return 1;
    }

    unsigned port = 0;
    for (const char *p = argv[2]; *p >= '0' && *p <= '9'; p++)
        port = port * 10u + (unsigned)(*p - '0');
    if (port == 0 || port > 65535u) {
        uart_puts("tcping: bad port\r\n");
        return 1;
    }

    unsigned count = 4;
    if (argc >= 4) {
        count = 0;
        for (const char *p = argv[3]; *p >= '0' && *p <= '9'; p++)
            count = count * 10u + (unsigned)(*p - '0');
        if (count == 0)
            count = 4;
        if (count > 100)
            count = 100;
    }

    unsigned open = 0, closed = 0, lost = 0;
    uint32_t best = 0xFFFFFFFFu, worst = 0, sum = 0;

    for (unsigned i = 1; i <= count; i++) {
        uint32_t rtt = 0;
        int r = -1;
        for (int attempt = 0; attempt < 2 && r < 0; attempt++)
            r = net_tcping(ip, (uint16_t)port, 1000u, &rtt);

        if (r == 0) {
            open++;
            sum += rtt;
            if (rtt < best) best = rtt;
            if (rtt > worst) worst = rtt;
            uart_printf("open    %u.%u.%u.%u:%u time %u ms\r\n",
                        ip[0], ip[1], ip[2], ip[3], port, (unsigned)rtt);
        } else if (r == 1) {
            closed++;
            uart_printf("refused %u.%u.%u.%u:%u\r\n",
                        ip[0], ip[1], ip[2], ip[3], port);
        } else {
            lost++;
            uart_printf("timeout %u.%u.%u.%u:%u\r\n",
                        ip[0], ip[1], ip[2], ip[3], port);
        }
    }

    uart_printf("tcping %u.%u.%u.%u:%u: open %u refused %u timeout %u of %u",
                ip[0], ip[1], ip[2], ip[3], port, open, closed, lost, count);
    if (open)
        uart_printf(", rtt min %u avg %u max %u ms",
                    (unsigned)best, (unsigned)(sum / open), (unsigned)worst);
    uart_puts("\r\n");
    return open ? 0 : 1;
}

static unsigned decarg(const char *s)
{
    unsigned v = 0;
    while (*s >= '0' && *s <= '9')
        v = v * 10u + (unsigned)(*s++ - '0');
    return v;
}

static void udp_rate_line(const char *tag, uint32_t frames, uint32_t bytes,
                          uint32_t ms)
{
    if (!ms)
        ms = 1;
    /* 32-bit only: no libgcc 64-bit division in this bare-metal build. */
    uint32_t bps = (bytes / ms) * 1000u + ((bytes % ms) * 1000u) / ms;
    uint32_t pps = (frames / ms) * 1000u + ((frames % ms) * 1000u) / ms;
    uint32_t mbit100 = bps / 1250u;      /* bytes/s * 8 / 1e6, in 0.01 Mbit/s */
    uart_printf("%s %u pkt, %u B in %u ms: %u pkt/s, %u.%02u Mbit/s payload\r\n",
                tag, frames, bytes, ms, pps, mbit100 / 100u, mbit100 % 100u);
}

int cmd_udprate(int argc, char **argv)
{
    static const char *usage =
        "usage: udprate tx host [port] [secs]\r\n"
        "       udprate rx [port] [secs]\r\n";
    uint16_t port = 5001;
    unsigned secs = 5;

    if (argc < 2) {
        uart_puts(usage);
        return 1;
    }

    if (argv[1][0] == 't' && argv[1][1] == 'x' && argv[1][2] == 0) {
        uint8_t ip[4];
        if (argc < 3 || parse_host(argv[2], ip) != 0) {
            uart_puts(usage);
            return 1;
        }
        if (argc >= 4) port = (uint16_t)decarg(argv[3]);
        if (argc >= 5) secs = decarg(argv[4]);
        if (port == 0) port = 5001;
        if (secs == 0 || secs > 60) secs = 5;

        static uint8_t payload[1472];
        for (unsigned i = 0; i < sizeof payload; i++)
            payload[i] = (uint8_t)i;

        uint32_t t0 = g_ms, frames = 0, bytes = 0, failed = 0;
        while (g_ms - t0 < secs * 1000u) {
            if (net_udp_send(ip, 5000, port, payload, sizeof payload) == 0) {
                frames++;
                bytes += sizeof payload;
            } else {
                failed++;
            }
            eth_link_task();
        }
        udp_rate_line("tx", frames, bytes, g_ms - t0);
        if (failed)
            uart_printf("   %u sends failed (link down?)\r\n", failed);
        return 0;
    }

    if (argv[1][0] == 'r' && argv[1][1] == 'x' && argv[1][2] == 0) {
        if (argc >= 3) port = (uint16_t)decarg(argv[2]);
        if (argc >= 4) secs = decarg(argv[3]);
        if (port == 0) port = 5001;
        if (secs == 0 || secs > 60) secs = 5;

        uint32_t frames = 0, bytes = 0;
        uint32_t el = net_udp_count(port, secs * 1000u, &frames, &bytes);
        udp_rate_line("rx", frames, bytes, el);
        return 0;
    }

    uart_puts(usage);
    return 1;
}

static int parse_port_spec(const char *s, unsigned *lo, unsigned *hi)
{
    unsigned a = 0, b = 0;
    int n = 0, m = 0;

    while (*s >= '0' && *s <= '9') {
        a = a * 10u + (unsigned)(*s++ - '0');
        n++;
    }
    if (!n)
        return -1;
    if (*s == '-') {
        s++;
        while (*s >= '0' && *s <= '9') {
            b = b * 10u + (unsigned)(*s++ - '0');
            m++;
        }
        if (!m)
            return -1;
    } else {
        b = a;
    }
    if (*s || a < 1u || b < 1u || a > 65535u || b > 65535u || a > b)
        return -1;
    *lo = a;
    *hi = b;
    return 0;
}

int cmd_tcpscan(int argc, char **argv)
{
    uint8_t ip[4];
    unsigned lo = 0, hi = 0, timeout = 300;

    if (argc < 3 || parse_host(argv[1], ip) != 0 ||
        parse_port_spec(argv[2], &lo, &hi) != 0) {
        uart_puts("usage: tcpscan host first[-last] [timeout_ms]\r\n");
        return 1;
    }
    if (argc >= 4)
        timeout = decarg(argv[3]);
    if (timeout < 50u || timeout > 5000u)
        timeout = 300u;
    if (hi - lo + 1u > 1024u) {
        hi = lo + 1023u;
        uart_puts("tcpscan: range capped at 1024 ports\r\n");
    }

    unsigned open = 0, refused = 0, lost = 0;
    for (unsigned p = lo; p <= hi; p++) {
        uint32_t rtt = 0;
        int r = net_tcping(ip, (uint16_t)p, timeout, &rtt);
        if (r == 0) {
            open++;
            uart_printf("open    %u.%u.%u.%u:%u time %u ms\r\n",
                        ip[0], ip[1], ip[2], ip[3], p, (unsigned)rtt);
        } else if (r == 1) {
            refused++;
        } else {
            lost++;
        }
    }
    uart_printf("tcpscan %u.%u.%u.%u %u-%u: open %u refused %u timeout %u of %u\r\n",
                ip[0], ip[1], ip[2], ip[3], lo, hi,
                open, refused, lost, hi - lo + 1u);
    return open ? 0 : 1;
}

static void tcp_rate_line(const char *tag, uint32_t bytes, uint32_t ms)
{
    if (!ms)
        ms = 1;
    uint32_t bps = (bytes / ms) * 1000u + ((bytes % ms) * 1000u) / ms;
    uint32_t mbit100 = bps / 1250u;      /* bytes/s * 8 / 1e6, in 0.01 Mbit/s */
    uart_printf("tcprate %s: %u B in %u ms: %u.%02u Mbit/s payload (MSS 512)\r\n",
                tag, bytes, ms, mbit100 / 100u, mbit100 % 100u);
}

struct tcp_count_ctx {
    uint32_t bytes;
};

static void tcp_count_sink(const uint8_t *data, uint32_t len, void *ctx)
{
    (void)data;
    ((struct tcp_count_ctx *)ctx)->bytes += len;
}

int cmd_tcprate(int argc, char **argv)
{
    uint8_t ip[4];
    unsigned port = 0, secs = 5;
    int tx;

    if (argc < 4 || (argv[1][0] != 't' && argv[1][0] != 'r') ||
        parse_host(argv[2], ip) != 0) {
        uart_puts("usage: tcprate tx|rx host port [secs]\r\n");
        return 1;
    }
    tx = (argv[1][0] == 't');
    port = decarg(argv[3]);
    if (port == 0 || port > 65535u) {
        uart_puts("tcprate: bad port\r\n");
        return 1;
    }
    if (argc >= 5)
        secs = decarg(argv[4]);
    if (secs == 0 || secs > 60u)
        secs = 5u;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    struct net_tcp c;
    int rc = net_tcp_open(&c, ip, (uint16_t)port, 3000u);
    if (rc == 1) {
        uart_printf("tcprate: %u.%u.%u.%u:%u refused (RST)\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    if (rc != 0) {
        uart_printf("tcprate: no answer from %u.%u.%u.%u:%u\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }

    if (tx) {
        static uint8_t block[4096];
        for (unsigned i = 0; i < sizeof block; i++)
            block[i] = (uint8_t)(i * 7u + 1u);
        uint32_t bytes = 0;
        int err = 0;
        t0 = g_ms;
        while (g_ms - t0 < secs * 1000u) {
            int sr = net_tcp_send_bulk(&c, 0, 0, block, sizeof block, 2000u);
            if (sr != 0) {
                err = sr;
                break;
            }
            bytes += sizeof block;
        }
        uint32_t el = g_ms - t0;
        net_tcp_close(&c, 1000u);
        tcp_rate_line("tx", bytes, el);
        if (err) {
            uart_printf("tcprate: send failed (%d)\r\n", err);
            return 1;
        }
        return bytes ? 0 : 1;
    }

    struct tcp_count_ctx cc = { 0 };
    t0 = g_ms;
    int rr = net_tcp_recv_for(&c, tcp_count_sink, &cc, secs * 1000u);
    uint32_t el = g_ms - t0;
    net_tcp_close(&c, 500u);
    tcp_rate_line("rx", cc.bytes, el);
    if (rr == 2) {
        uart_puts("tcprate: connection reset\r\n");
        return 1;
    }
    return cc.bytes ? 0 : 1;
}

static void lldp_print_text(const char *tag, const uint8_t *p, unsigned n)
{
    uart_printf("  %s: ", tag);
    for (unsigned i = 0; i < n; i++)
        uart_putc(p[i] >= 0x20u && p[i] < 0x7Fu ? (char)p[i] : '.');
    uart_puts("\r\n");
}

static void lldp_print_id(const char *tag, const uint8_t *p, unsigned n)
{
    if (n == 0)
        return;
    unsigned sub = p[0];
    const uint8_t *v = p + 1;
    unsigned m = n - 1u;

    if (sub == 4u && m == 6u) {          /* MAC address */
        uart_printf("  %s: %02x:%02x:%02x:%02x:%02x:%02x\r\n",
                    tag, v[0], v[1], v[2], v[3], v[4], v[5]);
        return;
    }
    lldp_print_text(tag, v, m);
}

int cmd_lldp(int argc, char **argv)
{
    unsigned secs = 35;

    if (argc >= 2)
        secs = decarg(argv[1]);
    if (secs == 0 || secs > 120)
        secs = 35;

    static uint8_t f[1536];
    uart_printf("lldp: listening %u s (a switch sends every 30 s)\r\n", secs);
    int len = net_lldp_wait(secs * 1000u, f, sizeof f);
    if (len <= 0) {
        uart_puts("lldp: no frame. Managed switches send LLDP; unmanaged\r\n"
                  "      switches and most home routers do not.\r\n");
        return 0;
    }

    struct net_lldp_info info;
    if (net_lldp_parse(f, (uint32_t)len, &info) != 0) {
        uart_puts("lldp: malformed LLDPDU\r\n");
        return 1;
    }
    uart_printf("lldp: %u B from %02x:%02x:%02x:%02x:%02x:%02x",
                (unsigned)len, f[6], f[7], f[8], f[9], f[10], f[11]);
    if (info.vlan)
        uart_printf(", vlan %u", info.vlan);
    uart_puts("\r\n");

    if (info.chassis)
        lldp_print_id("chassis", info.chassis, info.chassis_len);
    if (info.port)
        lldp_print_id("port", info.port, info.port_len);
    if (info.ttl)
        uart_printf("  ttl: %u s\r\n", info.ttl);
    if (info.port_desc)
        lldp_print_text("port desc", info.port_desc, info.port_desc_len);
    if (info.system)
        lldp_print_text("system", info.system, info.system_len);
    if (info.sys_desc)
        lldp_print_text("system desc", info.sys_desc, info.sys_desc_len);
    if (info.mgmt && info.mgmt_len >= 6u && info.mgmt[0] == 5u &&
        info.mgmt[1] == 1u)
        uart_printf("  mgmt: %u.%u.%u.%u\r\n",
                    info.mgmt[2], info.mgmt[3], info.mgmt[4], info.mgmt[5]);
    return 0;
}

int cmd_arpscan(int argc, char **argv)
{
    static const char *usage = "usage: arpscan host [count] [ms]\r\n";
    uint8_t first[4];

    if (argc < 2 || parse_host(argv[1], first) != 0) {
        uart_puts(usage);
        return 1;
    }
    unsigned count = (argc >= 3) ? decarg(argv[2]) : 254u;
    unsigned wait = (argc >= 4) ? decarg(argv[3]) : 2000u;
    if (count == 0 || count > 1024u)
        count = 254u;
    if (wait < 100u || wait > 30000u)
        wait = 2000u;

    static struct net_arp_entry hit[256];
    unsigned max = count < 256u ? count : 256u;
    unsigned n = (unsigned)net_arpscan(first, count, wait, hit, max);

    uint32_t last = ((uint32_t)first[0] << 24) | ((uint32_t)first[1] << 16) |
                    ((uint32_t)first[2] << 8) | first[3];
    last += count - 1u;
    uart_printf("arpscan %u.%u.%u.%u-%u.%u.%u.%u, %u ms\r\n",
                first[0], first[1], first[2], first[3],
                (unsigned)(last >> 24), (unsigned)((last >> 16) & 0xFFu),
                (unsigned)((last >> 8) & 0xFFu), (unsigned)(last & 0xFFu),
                wait);

    for (unsigned i = 0; i < n; i++)
        uart_printf("  %u.%u.%u.%u  %02x:%02x:%02x:%02x:%02x:%02x\r\n",
                    hit[i].ip[0], hit[i].ip[1], hit[i].ip[2], hit[i].ip[3],
                    hit[i].mac[0], hit[i].mac[1], hit[i].mac[2],
                    hit[i].mac[3], hit[i].mac[4], hit[i].mac[5]);
    uart_printf("arpscan: %u host%s\r\n", n, n == 1u ? "" : "s");
    return 0;
}

static int parse_mac(const char *s, uint8_t out[6])
{
    for (int i = 0; i < 6; i++) {
        unsigned v = 0;
        int d = 0;
        while (d < 2 && *s && *s != ':' && *s != '-') {
            char c = *s;
            unsigned x;
            if (c >= '0' && c <= '9')
                x = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                x = 10u + (unsigned)(c - 'a');
            else if (c >= 'A' && c <= 'F')
                x = 10u + (unsigned)(c - 'A');
            else
                return -1;
            v = (v << 4) | x;
            s++;
            d++;
        }
        if (d != 2)
            return -1;
        out[i] = (uint8_t)v;
        if (i < 5) {
            if (*s != ':' && *s != '-')
                return -1;
            s++;
        }
    }
    return *s ? -1 : 0;
}

int cmd_wol(int argc, char **argv)
{
    static const char *usage =
        "usage: wol aa:bb:cc:dd:ee:ff [host] [port] [count]\r\n"
        "       host defaults to 255.255.255.255 (broadcast)\r\n";
    uint8_t mac[6];
    uint8_t dst[4] = { 255, 255, 255, 255 };

    if (argc < 2 || parse_mac(argv[1], mac) != 0) {
        uart_puts(usage);
        return 1;
    }
    if (argc >= 3 && parse_host(argv[2], dst) != 0) {
        uart_puts(usage);
        return 1;
    }
    unsigned port = (argc >= 4) ? decarg(argv[3]) : 9u;
    unsigned count = (argc >= 5) ? decarg(argv[4]) : 3u;
    if (port == 0 || port > 65535u)
        port = 9u;
    if (count == 0 || count > 20u)
        count = 3u;

    /* After reset the MAC is off until eth_link_task has forced the PHY. */
    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    int sent = net_wol(mac, dst, (uint16_t)port, count);
    uart_printf("wol: %d/%u magic packet%s to %02x:%02x:%02x:%02x:%02x:%02x"
                " via %u.%u.%u.%u, udp port %u\r\n",
                sent, count, count == 1u ? "" : "s",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                dst[0], dst[1], dst[2], dst[3], port);
    return sent == (int)count ? 0 : 1;
}

int cmd_dns(int argc, char **argv)
{
    static const char *usage =
        "usage: dns <name> [server] [port]\r\n"
        "       server defaults to the first host of our subnet\r\n";
    const uint8_t *me = net_ip();
    uint8_t server[4] = { me[0], me[1], me[2], 1 };
    uint8_t out[4];

    if (argc < 2) {
        uart_puts(usage);
        return 1;
    }
    if (argc >= 3 && parse_host(argv[2], server) != 0) {
        uart_puts(usage);
        return 1;
    }

    unsigned port = (argc >= 4) ? decarg(argv[3]) : 53u;
    if (port == 0 || port > 65535u)
        port = 53u;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    uint16_t id = 0;
    int rc = net_dns_a(server, argv[1], out, 2000u, &id, (uint16_t)port);
    if (rc == -2) {
        uart_printf("dns: name too long or malformed\r\n");
        return 1;
    }
    if (rc != 0) {
        uart_printf("dns: no A record for %s from %u.%u.%u.%u\r\n",
                    argv[1], server[0], server[1], server[2], server[3]);
        return 1;
    }
    uart_printf("dns: %s is %u.%u.%u.%u (%u ms, id %04x)\r\n",
                argv[1], out[0], out[1], out[2], out[3],
                (unsigned)(g_ms - t0), id);
    return 0;
}

/* Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm). */
static void unix_to_utc(uint32_t t, unsigned *y, unsigned *mo, unsigned *d,
                        unsigned *h, unsigned *mi, unsigned *s)
{
    uint32_t days = t / 86400u;
    uint32_t rem = t % 86400u;
    *h = rem / 3600u;
    *mi = (rem % 3600u) / 60u;
    *s = rem % 60u;

    uint32_t z = days + 719468u;
    uint32_t era = z / 146097u;
    uint32_t doe = z - era * 146097u;
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    uint32_t yy = yoe + era * 400u;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp = (5u * doy + 2u) / 153u;
    uint32_t dd = doy - (153u * mp + 2u) / 5u + 1u;
    uint32_t mm = mp < 10u ? mp + 3u : mp - 9u;

    *y = mm <= 2u ? yy + 1u : yy;
    *mo = mm;
    *d = dd;
}

int cmd_sntp(int argc, char **argv)
{
    const uint8_t *me = net_ip();
    uint8_t server[4] = { me[0], me[1], me[2], 1 };

    if (argc >= 2 && parse_host(argv[1], server) != 0) {
        uart_puts("usage: sntp [server]\r\n"
                  "       server is a host name or IP; most routers serve ntp, this one\r\n"
                  "       may not, try 216.239.35.0 or 162.159.200.1\r\n");
        return 1;
    }

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    uint32_t unix_now = 0, rtt = 0;
    if (net_sntp(server, &unix_now, &rtt, 1000u) != 0) {
        uart_printf("sntp: no answer from %u.%u.%u.%u\r\n",
                    server[0], server[1], server[2], server[3]);
        return 1;
    }

    unsigned y, mo, d, h, mi, s;
    unix_to_utc(unix_now, &y, &mo, &d, &h, &mi, &s);
    uart_printf("sntp: %04u-%02u-%02u %02u:%02u:%02u utc (unix %u)\r\n",
                y, mo, d, h, mi, s, (unsigned)unix_now);
    uart_printf("      from %u.%u.%u.%u, %u ms\r\n",
                server[0], server[1], server[2], server[3], (unsigned)rtt);
    return 0;
}

int cmd_dhcp(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    struct net_dhcp_lease L;
    uart_puts("dhcp: discovering\r\n");
    int rc = net_dhcp(&L, 8000u);
    if (rc != 0) {
        static const char *why[] = { "", "no offer", "server NAK",
                                     "no ACK" };
        uart_printf("dhcp: failed (%s)\r\n",
                    (rc >= -3 && rc <= -1) ? why[-rc] : "error");
        return 1;
    }

    net_set_ip(L.ip);
    net_set_mask(L.mask);
    net_set_gateway(L.gw);
    net_set_dns(L.dns[0] | L.dns[1] | L.dns[2] | L.dns[3] ? L.dns : L.gw);
    uart_printf("dhcp: %u.%u.%u.%u/%u.%u.%u.%u, gw %u.%u.%u.%u\r\n",
                L.ip[0], L.ip[1], L.ip[2], L.ip[3],
                L.mask[0], L.mask[1], L.mask[2], L.mask[3],
                L.gw[0], L.gw[1], L.gw[2], L.gw[3]);
    uart_printf("      dns %u.%u.%u.%u, lease %u s\r\n",
                L.dns[0], L.dns[1], L.dns[2], L.dns[3], (unsigned)L.seconds);
    return 0;
}

/* TFTP download sink: print the file as text ('.' for anything not
 * printable) and keep an FNV-1a hash so the transfer can be checked
 * against the file on the server without a second look. */
struct tftp_sink {
    uint32_t bytes;
    uint32_t hash;
};

static void tftp_print(const uint8_t *data, uint32_t len, void *ctx)
{
    struct tftp_sink *s = (struct tftp_sink *)ctx;
    for (uint32_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        uart_putc((c == '\n' || c == '\r' || c == '\t' ||
                   (c >= 32u && c < 127u)) ? (char)c : '.');
        s->hash ^= c;
        s->hash *= 16777619u;
        s->bytes++;
    }
}

static int tftp_report(int rc, uint16_t err_code, const char *err_msg,
                       const uint8_t server[4])
{
    if (rc == -2)
        uart_printf("tftp: server error %u: %s\r\n", err_code, err_msg);
    else if (rc == -1)
        uart_printf("tftp: no answer from %u.%u.%u.%u\r\n",
                    server[0], server[1], server[2], server[3]);
    else if (rc == -3)
        uart_puts("tftp: filename too long\r\n");
    return rc == 0 ? 0 : 1;
}

int cmd_tftp(int argc, char **argv)
{
    static const char *usage =
        "usage: tftp get <server> <file> [port]\r\n"
        "       tftp put <server> <file> <text...>\r\n"
        "       get prints the file ('.' for non-printable bytes)\r\n";
    uint8_t server[4];

    if (argc < 4 || parse_host(argv[2], server) != 0) {
        uart_puts(usage);
        return 1;
    }

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    char err_msg[64];
    uint16_t err_code = 0;
    uint32_t bytes = 0;

    if (argv[1][0] == 'g') {
        unsigned port = (argc >= 5) ? decarg(argv[4]) : 69u;
        if (port == 0 || port > 65535u)
            port = 69u;

        uart_printf("tftp: get %s from %u.%u.%u.%u:%u\r\n", argv[3],
                    server[0], server[1], server[2], server[3], port);
        struct tftp_sink s = { 0, 2166136261u };
        int rc = net_tftp_get(server, argv[3], (uint16_t)port, tftp_print, &s,
                              &bytes, &err_code, err_msg, sizeof err_msg);
        if (rc != 0)
            return tftp_report(rc, err_code, err_msg, server);
        uart_printf("\r\ntftp: %u bytes, fnv1a %08x, %u ms\r\n",
                    (unsigned)s.bytes, (unsigned)s.hash,
                    (unsigned)(g_ms - t0));
        return 0;
    }

    if (argv[1][0] == 'p') {
        static char text[512];
        uint32_t n = 0;
        for (int a = 4; a < argc; a++) {
            const char *w = argv[a];
            uint32_t wl = 0;
            while (w[wl])
                wl++;
            if (n + wl + 1u >= sizeof text) {
                uart_puts("tftp: text too long (512 bytes max)\r\n");
                return 1;
            }
            if (a > 4)
                text[n++] = ' ';
            for (uint32_t i = 0; i < wl; i++)
                text[n++] = w[i];
        }
        if (n == 0) {
            uart_puts(usage);
            return 1;
        }

        uart_printf("tftp: put %s (%u bytes) to %u.%u.%u.%u\r\n", argv[3],
                    (unsigned)n, server[0], server[1], server[2], server[3]);
        int rc = net_tftp_put(server, argv[3], 69u,
                              (const uint8_t *)text, n, &bytes,
                              &err_code, err_msg, sizeof err_msg);
        if (rc != 0)
            return tftp_report(rc, err_code, err_msg, server);
        uart_printf("tftp: sent %u bytes, %u ms\r\n",
                    (unsigned)bytes, (unsigned)(g_ms - t0));
        return 0;
    }

    uart_puts(usage);
    return 1;
}

/* TCP echo round-trip: send the text (or a default greeting) to an echo
 * server, print what comes back and compare the length. The sink is the
 * same printer/hash used by tftp get. */
int cmd_tcpecho(int argc, char **argv)
{
    uint8_t ip[4];
    static char text[1024];

    if (argc < 3 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: tcpecho host port [text...]\r\n"
                  "       no text: sends \"hello from f767-console\"\r\n");
        return 1;
    }
    unsigned port = decarg(argv[2]);
    if (port == 0 || port > 65535u) {
        uart_puts("tcpecho: bad port\r\n");
        return 1;
    }

    uint32_t n = 0;
    for (int a = 3; a < argc; a++) {
        const char *w = argv[a];
        uint32_t wl = 0;
        while (w[wl])
            wl++;
        if (n + wl + 2u > sizeof text) {
            uart_puts("tcpecho: text too long (1023 bytes max)\r\n");
            return 1;
        }
        if (a > 3)
            text[n++] = ' ';
        for (uint32_t i = 0; i < wl; i++)
            text[n++] = w[i];
    }
    if (n == 0) {
        const char *d = "hello from f767-console";
        while (*d)
            text[n++] = *d++;
    }

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    struct tftp_sink s = { 0, 2166136261u };
    uint32_t echoed = 0;
    int rc = net_tcpecho(ip, (uint16_t)port, text, n, tftp_print, &s,
                         &echoed, 2000u);
    if (rc == 0) {
        uart_printf("\r\ntcpecho: %u/%u bytes echoed, fnv1a %08x, %u ms\r\n",
                    (unsigned)echoed, (unsigned)n, (unsigned)s.hash,
                    (unsigned)(g_ms - t0));
        return 0;
    }
    if (rc == 1) {
        uart_printf("\r\ntcpecho: %u.%u.%u.%u:%u refused (RST)\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    if (rc == 2) {
        uart_printf("\r\ntcpecho: closed after %u/%u bytes\r\n",
                    (unsigned)echoed, (unsigned)n);
        return 1;
    }
    if (rc == -1) {
        uart_printf("tcpecho: no answer from %u.%u.%u.%u:%u\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    uart_puts("tcpecho: bad argument\r\n");
    return 1;
}

/* HTTP GET: prints the whole response (headers and body) with the same
 * printer and FNV-1a hash as tftp get, then the parsed status code. */
int cmd_httpget(int argc, char **argv)
{
    uint8_t ip[4];

    if (argc < 2 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: httpget host [port] [path]\r\n"
                  "       port defaults to 80, path to /\r\n");
        return 1;
    }

    unsigned port = 80;
    int path_arg = 2;
    if (argc >= 3) {
        const char *p = argv[2];
        int digits = *p != 0;
        for (const char *q = p; *q; q++)
            if (*q < '0' || *q > '9')
                digits = 0;
        if (digits) {
            port = decarg(p);
            path_arg = 3;
        }
    }
    if (port == 0 || port > 65535u) {
        uart_puts("httpget: bad port\r\n");
        return 1;
    }
    const char *path = (argc > path_arg) ? argv[path_arg] : "/";

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    struct tftp_sink s = { 0, 2166136261u };
    uint32_t bytes = 0;
    unsigned status = 0;
    int rc = net_http_get(ip, (uint16_t)port, path, tftp_print, &s,
                          &bytes, &status, 2000u);
    if (rc == 0) {
        uart_printf("\r\nhttpget: status %u, %u bytes, fnv1a %08x, %u ms\r\n",
                    status, (unsigned)bytes, (unsigned)s.hash,
                    (unsigned)(g_ms - t0));
        return 0;
    }
    if (rc == 1) {
        uart_printf("\r\nhttpget: %u.%u.%u.%u:%u refused (RST)\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    if (rc == 2) {
        uart_printf("\r\nhttpget: connection reset or cut after %u bytes\r\n",
                    (unsigned)bytes);
        return 1;
    }
    if (rc == -1) {
        uart_printf("httpget: no answer from %u.%u.%u.%u:%u\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    uart_puts("httpget: bad path (must start with /, no spaces, 200 max)\r\n");
    return 1;
}

int cmd_phyerr(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? decarg(argv[1]) : 5u;
    if (secs < 1u || secs > 120u)
        secs = 5u;

    struct eth_mmc a, b;
    eth_mmc_read(&a);
    (void)mdio_read(0, 26);            /* clear the symbol-error counter */

    unsigned up = 0, n = 0, edges = 0, bad = 0, en = 0;
    unsigned up_runs = 0, dn_runs = 0;
    uint32_t up_sum = 0, dn_sum = 0, up_max = 0, dn_max = 0;
    int prev = -1;
    uint32_t run_start = g_ms;
    uint32_t t0 = g_ms;
    while (g_ms - t0 < secs * 1000u) {
        /* BMSR link is latched low: the first read clears the latch, the
           second returns the live level. */
        (void)mdio_read(0, 1);
        uint16_t r = mdio_read(0, 1);
        uint16_t mode = mdio_read(0, 17);   /* MODE_CTRL, bit1 ENERGYON */
        /* bit 3 (autoneg ability) is hard-wired to 1 in the LAN8742A; a
           zero means the MDIO transfer itself failed, not the link. 0xffff
           is the idle level of a bus nobody drives, so it is not a read. */
        if (!(r & 0x0008u) || r == 0xFFFFu)
            bad++;
        if (mode & 0x0002u)
            en++;
        int v = (r & 0x0004u) ? 1 : 0;
        if (v)
            up++;
        if (prev >= 0 && v != prev) {
            uint32_t run = g_ms - run_start;
            if (v) {                    /* a down-run just ended */
                dn_sum += run;
                dn_runs++;
                if (run > dn_max)
                    dn_max = run;
            } else {
                up_sum += run;
                up_runs++;
                if (run > up_max)
                    up_max = run;
            }
            run_start = g_ms;
            edges++;
        }
        prev = v;
        n++;
        for (volatile uint32_t d = 0; d < 200u; d++) {}
    }

    eth_mmc_read(&b);
    uint32_t rxo, rxd, txo, txe;
    eth_stats(&rxo, &rxd, &txo, &txe);
    uint16_t sym = mdio_read(0, 26);   /* symbol errors, cleared on read */
    uint16_t bmsr = mdio_read(0, 1);
    uint16_t spec = mdio_read(0, 31);
    uint32_t p = n ? (up * 1000u) / n : 0;
    uint32_t e = n ? (en * 1000u) / n : 0;

    uart_printf("phyerr %u s, %u samples, %u edges, %u bad mdio\r\n",
                secs, n, edges, bad);
    uart_printf("  link %u.%u%% up, energyon %u.%u%%\r\n",
                p / 10u, p % 10u, e / 10u, e % 10u);
    uart_printf("  runs up %u/%u ms, down %u/%u ms (avg/max)\r\n",
                up_runs ? up_sum / up_runs : 0, up_max,
                dn_runs ? dn_sum / dn_runs : 0, dn_max);
    uart_printf("  mmc  rx crc %u, align %u, good unicast %u, tx good %u\r\n",
                (unsigned)(b.rx_crc - a.rx_crc),
                (unsigned)(b.rx_align - a.rx_align),
                (unsigned)(b.rx_unicast - a.rx_unicast),
                (unsigned)(b.tx_good - a.tx_good));
    uart_printf("  abs  rx crc %u, align %u, good unicast %u, tx good %u\r\n",
                (unsigned)b.rx_crc, (unsigned)b.rx_align,
                (unsigned)b.rx_unicast, (unsigned)b.tx_good);
    uart_printf("  ours rx %u (drop %u), tx %u (err %u)\r\n",
                (unsigned)rxo, (unsigned)rxd, (unsigned)txo, (unsigned)txe);
    uart_printf("  phy  sym err %u, bmsr %04x, spec %04x, dbgr %08x\r\n",
                sym, bmsr, spec, (unsigned)eth_mac_debug());
    return 0;
}

/* One line per second, plus the longest up and down runs. This is the
 * timeline view: whether the link drops periodically, and whether the PHY
 * is being reset behind our back (BCR would revert to an autoneg value). */
int cmd_linkmon(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? decarg(argv[1]) : 10u;
    if (secs < 2u || secs > 600u)
        secs = 10u;

    unsigned up = 0, n = 0, edges = 0, en = 0;
    unsigned up_runs = 0, dn_runs = 0;
    uint32_t up_sum = 0, dn_sum = 0, up_max = 0, dn_max = 0;
    int prev = -1;
    uint32_t t0 = g_ms, run_start = t0;
    (void)mdio_read(0, 26);            /* clear the symbol-error counter */

    uart_printf("linkmon %u s\r\n", secs);
    uart_puts("  t  link%  ener%  edges  sym  run   reg31 bcr\r\n");

    for (unsigned s = 0; s < secs; s++) {
        uint32_t deadline = t0 + (s + 1u) * 1000u;
        unsigned s_up = 0, s_n = 0, s_edge = 0, s_en = 0, s_max = 0;
        uint32_t s_run = 0, s_run_start = run_start;

        while ((int32_t)(deadline - g_ms) > 0) {
            (void)mdio_read(0, 1);
            uint16_t r = mdio_read(0, 1);
            uint16_t mode = mdio_read(0, 17);
            int v = (r & 0x0004u) ? 1 : 0;

            if (mode & 0x0002u) {
                en++;
                s_en++;
            }
            if (v) {
                up++;
                s_up++;
            }
            if (prev >= 0 && v != prev) {
                uint32_t run = g_ms - run_start;
                if (v) {
                    dn_sum += run;
                    dn_runs++;
                    if (run > dn_max)
                        dn_max = run;
                } else {
                    up_sum += run;
                    up_runs++;
                    if (run > up_max)
                        up_max = run;
                }
                s_edge++;
                run_start = g_ms;
                edges++;
            }
            s_run = g_ms - s_run_start;
            if (s_run > s_max)
                s_max = s_run;
            prev = v;
            n++;
            s_n++;
            for (volatile uint32_t d = 0; d < 200u; d++) {}
        }

        uint16_t sym = mdio_read(0, 26);
        uint16_t r31 = mdio_read(0, 31);
        uint16_t bcr = mdio_read(0, 0);
        uint32_t pl = s_n ? (s_up * 1000u) / s_n : 0;
        uint32_t pe = s_n ? (s_en * 1000u) / s_n : 0;
        uart_printf(" %3u  %2u.%u  %2u.%u  %5u  %3u  %4u  %04x  %04x\r\n",
                    s + 1u, pl / 10u, pl % 10u, pe / 10u, pe % 10u,
                    s_edge, sym, s_max, r31, bcr);
    }

    uart_printf("link %u.%u%%, energyon %u.%u%%, %u edges, %u samples\r\n",
                n ? (up * 1000u) / n / 10u : 0, n ? (up * 1000u) / n % 10u : 0,
                n ? (en * 1000u) / n / 10u : 0, n ? (en * 1000u) / n % 10u : 0,
                edges, n);
    uart_printf("runs up %u/%u ms, down %u/%u ms (avg/max)\r\n",
                up_runs ? up_sum / up_runs : 0, up_max,
                dn_runs ? dn_sum / dn_runs : 0, dn_max);
    return 0;
}

/* Internal loopback: mac loops TX back inside the MAC, phy loops it inside
 * the PHY (BMCR bit 14) and never touches the wire. Both send the same
 * pattern and compare what comes back, so a clean mac run and a dirty phy
 * run pin the fault on the PHY instead of the DMA or the address filter. */
int cmd_loopback(int argc, char **argv)
{
    const char *mode = (argc >= 2) ? argv[1] : "mac";
    unsigned count = (argc >= 3) ? decarg(argv[2]) : 10u;
    static uint8_t tx[128];
    static uint8_t rx[1600];
    int is_phy = (mode[0] == 'p');
    int is_off = (mode[0] == 'o');
    int is_10 = is_phy && mode[3] == '1';       /* phy10: 10M loopback */
    uint32_t cfg = REG32(MAC_BASE);

    if (count == 0u || count > 200u)
        count = 10u;

    if (is_off) {
        REG32(MAC_BASE) = (cfg & ~MAC_CONFIG_LM) | (1u << 3) | (1u << 2);
        mdio_write(0, 0, 0x2000);
        uart_puts("loopback off\r\n");
        return 0;
    }

    struct eth_mmc a, b;
    eth_mmc_read(&a);

    if (is_phy) {
        /* the MAC speed must match the PHY: clear FES/DM before setting */
        REG32(MAC_BASE) = (cfg & ~(MAC_CONFIG_LM | (1u << 14) | (1u << 11))) |
                          (1u << 3) | (1u << 2) |
                          (is_10 ? 0u : (1u << 14)) | (1u << 11); /* full */
        mdio_write(0, 0, is_10 ? 0x4100 : 0x6100); /* loopback, AN off */
    } else {
        REG32(MAC_BASE) = (cfg & ~MAC_CONFIG_LM) | MAC_CONFIG_LM |
                          (1u << 3) | (1u << 2);
    }
    for (uint32_t t = g_ms; g_ms - t < 100u;)
        ;

    uint8_t *m = (uint8_t *)tx;
    const uint8_t *mm = net_mac();
    for (int i = 0; i < 6; i++)
        m[i] = 0xFF;
    for (int i = 0; i < 6; i++)
        m[6 + i] = mm[i];
    m[12] = 0x88;
    m[13] = 0xB5;

    unsigned sent = 0, got = 0, match = 0;
    for (unsigned k = 0; k < count; k++) {
        for (unsigned i = 0; i < 60u; i++)
            m[14u + i] = (uint8_t)(k * 7u + i);
        if (eth_send(tx, 74u) == 0)
            sent++;

        uint32_t t = g_ms;
        while (g_ms - t < 50u) {
            int len = eth_recv(rx, sizeof rx);
            if (len < 0)
                continue;
            if (len >= 74 && rx[12] == 0x88 && rx[13] == 0xB5) {
                got++;
                unsigned ok = 1;
                for (unsigned i = 0; i < 60u; i++)
                    if (rx[14u + i] != (uint8_t)(k * 7u + i))
                        ok = 0;
                if (ok)
                    match++;
                break;
            }
        }
    }

    eth_mmc_read(&b);
    REG32(MAC_BASE) = cfg | (1u << 3) | (1u << 2);
    if (is_phy)
        mdio_write(0, 0, 0x2000);

    uart_printf("loopback %s: sent %u, got %u, match %u, crc %u, align %u, "
                "txgood %u\r\n",
                is_10 ? "phy10" : (is_phy ? "phy" : "mac"),
                sent, got, match,
                (unsigned)(b.rx_crc - a.rx_crc),
                (unsigned)(b.rx_align - a.rx_align),
                (unsigned)(b.tx_good - a.tx_good));
    return match == sent ? 0 : 1;
}

/* Restart autoneg advertising only 100BASE-TX full duplex and watch what
 * the partner answers. If AUTONEG_EXP page-received never sets, the FLP
 * receiver is dead and no autoneg is possible, which makes forced mode the
 * only choice (and the partner falls back to parallel detection). */
int cmd_anprobe(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? decarg(argv[1]) : 10u;
    if (secs < 2u || secs > 60u)
        secs = 10u;

    eth_link_auto = 0;
    mdio_write(0, 4, 0x0101);          /* 100M full + selector 00001 */
    mdio_write(0, 0, 0x3300);          /* autoneg on + restart */

    uart_puts("anprobe: advertising 100M full only\r\n");
    uart_puts("  t bmcr   bmsr   lpa    exp    link an cplt\r\n");
    for (unsigned s = 0; s < secs; s++) {
        uint16_t bmcr = mdio_read(0, 0);
        (void)mdio_read(0, 1);
        uint16_t bmsr = mdio_read(0, 1);
        uint16_t lpa = mdio_read(0, 5);
        uint16_t exp = mdio_read(0, 6);
        uart_printf(" %2u %04x  %04x  %04x  %04x  %u    %u\r\n",
                    s + 1u, bmcr, bmsr, lpa, exp,
                    (bmsr & 0x0004u) ? 1u : 0u, (bmsr & 0x0020u) ? 1u : 0u);
        uint32_t t = g_ms;
        while (g_ms - t < 1000u)
            ;
    }

    /* back to the mode this board actually works in */
    mdio_write(0, 4, 0x01E1);
    mdio_write(0, 0, 0x2000);
    REG32(MAC_BASE) = (1u << 3) | (1u << 2) | (1u << 14);
    uart_puts("anprobe: restored 100M half forced\r\n");
    return 0;
}

int cmd_udpsend(int argc, char **argv)
{
    uint8_t ip[4];
    static char text[1024];

    if (argc < 4 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: udpsend host port text...\r\n");
        return 1;
    }
    unsigned port = decarg(argv[2]);
    if (port == 0 || port > 65535u) {
        uart_puts("udpsend: bad port\r\n");
        return 1;
    }
    uint32_t n = 0;
    for (int a = 3; a < argc; a++) {
        const char *w = argv[a];
        uint32_t wl = 0;
        while (w[wl])
            wl++;
        if (n + wl + 2u > sizeof text) {
            uart_puts("udpsend: text too long (1023 bytes max)\r\n");
            return 1;
        }
        if (a > 3)
            text[n++] = ' ';
        for (uint32_t i = 0; i < wl; i++)
            text[n++] = w[i];
    }

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();
    t0 = g_ms;
    if (net_udp_send(ip, 5304u, (uint16_t)port, text, n) != 0) {
        uart_printf("udpsend: send failed (no ARP for %u.%u.%u.%u?)\r\n",
                    ip[0], ip[1], ip[2], ip[3]);
        return 1;
    }
    uart_printf("udpsend: %u bytes to %u.%u.%u.%u:%u, %u ms\r\n",
                (unsigned)n, ip[0], ip[1], ip[2], ip[3], port,
                (unsigned)(g_ms - t0));
    return 0;
}

struct udpl_ctx {
    unsigned count;
};

static void udpl_sink(const uint8_t src[4], uint16_t sport,
                      const uint8_t *data, uint32_t len, void *v)
{
    struct udpl_ctx *s = (struct udpl_ctx *)v;
    uart_printf("  udp %u.%u.%u.%u:%u -> %u bytes: ",
                src[0], src[1], src[2], src[3], sport, (unsigned)len);
    uint32_t lim = len > 200u ? 200u : len;
    for (uint32_t i = 0; i < lim; i++) {
        uint8_t c = data[i];
        uart_putc((c >= 32u && c < 127u) ? (char)c : '.');
    }
    if (len > lim)
        uart_puts("...");
    uart_puts("\r\n");
    s->count++;
}

int cmd_udplisten(int argc, char **argv)
{
    unsigned port = (argc >= 2) ? decarg(argv[1]) : 5001u;
    unsigned secs = (argc >= 3) ? decarg(argv[2]) : 5u;
    if (port == 0 || port > 65535u)
        port = 5001u;
    if (secs < 1u || secs > 300u)
        secs = 5u;
    int bg = (argc >= 4 && strcmp(argv[3], "bg") == 0);

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    if (bg) {
        if (net_udp_listen_bg((uint16_t)port, secs * 1000u) != 0) {
            uart_puts("udplisten: no free socket\r\n");
            return 1;
        }
        uart_printf("udplisten: background port %u for %u s\r\n", port, secs);
        return 0;
    }

    struct udpl_ctx ctx = { 0 };
    uart_printf("udplisten: port %u for %u s\r\n", port, secs);
    (void)net_udp_listen((uint16_t)port, secs * 1000u, udpl_sink, &ctx);
    uart_printf("udplisten: %u datagrams\r\n", ctx.count);
    return 0;
}

int cmd_tcpserve(int argc, char **argv)
{
    unsigned port = (argc >= 2) ? decarg(argv[1]) : 5000u;
    unsigned secs = (argc >= 3) ? decarg(argv[2]) : 15u;
    if (port == 0 || port > 65535u)
        port = 5000u;
    if (secs < 1u || secs > 120u)
        secs = 15u;
    int bg = (argc >= 4 && strcmp(argv[3], "bg") == 0);

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    if (bg) {
        if (net_tcp_echo_bg((uint16_t)port, secs * 1000u) != 0) {
            uart_puts("tcpserve: background server already running\r\n");
            return 1;
        }
        uart_printf("tcpserve: background echo on port %u for %u s\r\n",
                    port, secs);
        return 0;
    }

    uint32_t bytes = 0;
    uart_printf("tcpserve: echo on port %u, waiting up to %u s\r\n", port, secs);
    int n = net_tcp_echo_srv((uint16_t)port, secs * 1000u, 0, 0, &bytes);
    if (n <= 0) {
        uart_puts("tcpserve: no connection\r\n");
        return 1;
    }
    uart_printf("tcpserve: served %d connection, %u bytes echoed\r\n",
                n, (unsigned)bytes);
    return 0;
}

int cmd_httppost(int argc, char **argv)
{
    uint8_t ip[4];
    static char text[512];

    if (argc < 3 || parse_host(argv[1], ip) != 0) {
        uart_puts("usage: httppost host [port] path [text...]\r\n");
        return 1;
    }
    unsigned port = 80;
    int path_i = 2;
    if (argc >= 3) {
        const char *p = argv[2];
        int digits = *p != 0;
        for (const char *q = p; *q; q++)
            if (*q < '0' || *q > '9')
                digits = 0;
        if (digits) {
            port = decarg(p);
            path_i = 3;
        }
    }
    if (port == 0 || port > 65535u) {
        uart_puts("httppost: bad port\r\n");
        return 1;
    }
    if (path_i >= argc) {
        uart_puts("usage: httppost host [port] path [text...]\r\n");
        return 1;
    }
    const char *path = argv[path_i];

    uint32_t n = 0;
    for (int a = path_i + 1; a < argc; a++) {
        const char *w = argv[a];
        uint32_t wl = 0;
        while (w[wl])
            wl++;
        if (n + wl + 2u > sizeof text) {
            uart_puts("httppost: text too long (511 bytes max)\r\n");
            return 1;
        }
        if (a > path_i + 1)
            text[n++] = ' ';
        for (uint32_t i = 0; i < wl; i++)
            text[n++] = w[i];
    }

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    struct tftp_sink s = { 0, 2166136261u };
    uint32_t bytes = 0;
    unsigned status = 0;
    int rc = net_http_post(ip, (uint16_t)port, path, text, n, tftp_print, &s,
                           &bytes, &status, 2000u);
    if (rc == 0) {
        uart_printf("\r\nhttppost: status %u, %u bytes, fnv1a %08x, %u ms\r\n",
                    status, (unsigned)bytes, (unsigned)s.hash,
                    (unsigned)(g_ms - t0));
        return 0;
    }
    if (rc == 1) {
        uart_printf("\r\nhttppost: %u.%u.%u.%u:%u refused (RST)\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    if (rc == 2) {
        uart_printf("\r\nhttppost: connection reset or cut after %u bytes\r\n",
                    (unsigned)bytes);
        return 1;
    }
    if (rc == -1) {
        uart_printf("httppost: no answer from %u.%u.%u.%u:%u\r\n",
                    ip[0], ip[1], ip[2], ip[3], port);
        return 1;
    }
    uart_puts("httppost: bad path (must start with /, no spaces, 200 max) "
              "or body too long\r\n");
    return 1;
}

int cmd_traceroute(int argc, char **argv)
{
    uint8_t dst[4];
    if (argc < 2 || parse_host(argv[1], dst) != 0) {
        uart_puts("usage: traceroute host [max hops]\r\n");
        return 1;
    }
    unsigned max = (argc >= 3) ? decarg(argv[2]) : 30u;
    if (max < 1u || max > 64u)
        max = 30u;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)   /* MAC off after reset */
        eth_link_task();

    uart_printf("traceroute to %u.%u.%u.%u, %u hops max, 1000 ms timeout\r\n",
                dst[0], dst[1], dst[2], dst[3], max);
    unsigned timeouts = 0;
    for (unsigned h = 1; h <= max; h++) {
        uint8_t hop[4] = { 0, 0, 0, 0 };
        int reached = 0;
        uint32_t rtt = 0;
        if (net_trace_hop(dst, (uint16_t)h, (uint8_t)h, 1000u, hop,
                          &reached, &rtt) != 0) {
            uart_printf(" %2u  *\r\n", h);
            if (++timeouts >= 3u)
                break;
            continue;
        }
        timeouts = 0;
        uart_printf(" %2u  %u.%u.%u.%u  %u ms\r\n", h,
                    hop[0], hop[1], hop[2], hop[3], (unsigned)rtt);
        if (reached) {
            uart_printf("traceroute: reached %u.%u.%u.%u in %u hops\r\n",
                        dst[0], dst[1], dst[2], dst[3], h);
            return 0;
        }
    }
    uart_puts("traceroute: destination not reached\r\n");
    return 1;
}

/* Per-hop loss and RTT statistics using the same ICMP probes as traceroute. */
struct mtr_slot {
    uint8_t ip[4];
    unsigned sent, recv;
    uint32_t min, max, sum, last;
};

int cmd_mtr(int argc, char **argv)
{
    uint8_t dst[4];
    if (argc < 2 || parse_host(argv[1], dst) != 0) {
        uart_puts("usage: mtr host [rounds] [max_hops]\r\n");
        return 1;
    }
    unsigned rounds = (argc >= 3) ? decarg(argv[2]) : 5u;
    if (rounds < 1u || rounds > 20u)
        rounds = 5u;
    unsigned max = (argc >= 4) ? decarg(argv[3]) : 30u;
    if (max < 1u || max > 64u)
        max = 30u;

    uint32_t t0 = g_ms;
    while (!eth_tx_ready() && g_ms - t0 < 6000u)
        eth_link_task();

    static struct mtr_slot s[64];
    for (unsigned i = 0; i < max; i++) {
        for (int k = 0; k < 4; k++)
            s[i].ip[k] = 0;
        s[i].sent = s[i].recv = 0;
        s[i].min = 0xFFFFFFFFu;
        s[i].max = s[i].sum = s[i].last = 0;
    }

    uint16_t seq = 1;
    unsigned dest_hop = 0, max_sent = 0, reached_any = 0;
    for (unsigned r = 0; r < rounds; r++) {
        unsigned silent = 0;
        unsigned limit = dest_hop ? dest_hop : max;
        for (unsigned h = 1; h <= limit; h++) {
            uint8_t hop[4] = { 0, 0, 0, 0 };
            int reached = 0;
            uint32_t rtt = 0;
            int rc = net_trace_hop(dst, seq++, (uint8_t)h, 1000u, hop,
                                   &reached, &rtt);
            struct mtr_slot *e = &s[h - 1];
            e->sent++;
            if (h > max_sent)
                max_sent = h;
            if (rc == 0) {
                e->recv++;
                for (int k = 0; k < 4; k++)
                    e->ip[k] = hop[k];
                if (rtt < e->min) e->min = rtt;
                if (rtt > e->max) e->max = rtt;
                e->sum += rtt;
                e->last = rtt;
                silent = 0;
                if (reached) {
                    dest_hop = h;
                    reached_any = 1;
                    break;
                }
            } else {
                silent++;
                if (silent >= 3u)
                    break;
            }
        }
    }

    uart_printf("mtr to %u.%u.%u.%u, %u rounds, %u hops max, 1000 ms timeout\r\n",
                dst[0], dst[1], dst[2], dst[3], rounds, max);
    uart_puts("hop  host             sent recv loss  last   avg   min   max\r\n");
    for (unsigned h = 1; h <= max_sent; h++) {
        struct mtr_slot *e = &s[h - 1];
        if (!e->sent)
            continue;
        char ipbuf[16];
        if (e->recv)
            snprintf(ipbuf, sizeof ipbuf, "%u.%u.%u.%u",
                     e->ip[0], e->ip[1], e->ip[2], e->ip[3]);
        else
            snprintf(ipbuf, sizeof ipbuf, "*");
        unsigned loss = 100u * (e->sent - e->recv) / e->sent;
        uart_printf(" %2u  %-15s  %4u %4u %3u%%",
                    h, ipbuf, e->sent, e->recv, loss);
        if (e->recv) {
            unsigned avg = e->sum / e->recv;
            uart_printf("  %4u  %4u  %4u  %4u\r\n",
                        (unsigned)e->last, avg, (unsigned)e->min,
                        (unsigned)e->max);
        } else {
            uart_puts("     -     -     -     -\r\n");
        }
    }
    if (reached_any) {
        uart_printf("mtr: reached %u.%u.%u.%u in %u hops\r\n",
                    dst[0], dst[1], dst[2], dst[3], dest_hop);
        return 0;
    }
    uart_puts("mtr: destination not reached\r\n");
    return 1;
}

/* Passive frame printer: prints the first 200 frames matching the filter
 * (all, arp, ip, icmp, tcp, udp) during the window. Answers nothing. */
static int word_is(const char *s, const char *w)
{
    while (*w)
        if (*s++ != *w++)
            return 0;
    return *s == 0;
}

static int addr4_eq(const uint8_t a[4], const uint8_t b[4])
{
    for (int i = 0; i < 4; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static void sniff_flags(char *out, uint8_t fl)
{
    static const char names[6] = { 'F', 'S', 'R', 'P', 'A', 'U' };
    static const uint8_t bits[6] = { 1, 2, 4, 8, 16, 32 };
    unsigned n = 0;
    for (int i = 0; i < 6; i++)
        if (fl & bits[i])
            out[n++] = names[i];
    out[n] = 0;
}

int cmd_sniff(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? decarg(argv[1]) : 5u;
    if (secs < 1u || secs > 120u)
        secs = 5u;
    const char *filter = "all";
    uint8_t host[4] = { 0, 0, 0, 0 };
    uint16_t want_port = 0;
    int have_host = 0, have_port = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (word_is(a, "host")) {
            if (i + 1 >= argc || parse_host(argv[++i], host) != 0) {
                uart_puts("usage: sniff [secs] [all|arp|ip|icmp|tcp|udp] [host name|ip] [port N]\r\n");
                return 1;
            }
            have_host = 1;
        } else if (word_is(a, "port")) {
            unsigned p = 0;
            if (i + 1 >= argc)
                p = 0;
            else
                p = decarg(argv[++i]);
            if (p == 0 || p > 65535u) {
                uart_puts("usage: sniff [secs] [all|arp|ip|icmp|tcp|udp] [host name|ip] [port N]\r\n");
                return 1;
            }
            want_port = (uint16_t)p;
            have_port = 1;
        } else if (word_is(a, "all") || word_is(a, "arp") ||
                   word_is(a, "ip") || word_is(a, "icmp") ||
                   word_is(a, "tcp") || word_is(a, "udp")) {
            filter = a;
        } else {
            uart_puts("usage: sniff [secs] [all|arp|ip|icmp|tcp|udp] [host name|ip] [port N]\r\n");
            return 1;
        }
    }

    int f_all = word_is(filter, "all");
    int f_arp = f_all || word_is(filter, "arp");
    int f_ip = f_all || word_is(filter, "ip") || word_is(filter, "icmp") ||
               word_is(filter, "tcp") || word_is(filter, "udp");
    int f_icmp = f_all || word_is(filter, "icmp");
    int f_tcp = f_all || word_is(filter, "tcp");
    int f_udp = f_all || word_is(filter, "udp");
    if (have_host || have_port) {
        f_arp = 0;                     /* host/port filters are IPv4-only */
        f_ip = 1;
    }
    if (!f_arp && !f_ip) {
        uart_puts("usage: sniff [secs] [all|arp|ip|icmp|tcp|udp] [host name|ip] [port N]\r\n");
        return 1;
    }

    static uint8_t f[1600];
    unsigned shown = 0;
    uint32_t t0 = g_ms;
    uart_printf("sniff %u s, filter %s", secs, filter);
    if (have_host)
        uart_printf(" host %u.%u.%u.%u", host[0], host[1], host[2], host[3]);
    if (have_port)
        uart_printf(" port %u", (unsigned)want_port);
    uart_puts("\r\n");
    while (g_ms - t0 < secs * 1000u && shown < 200u) {
        int len = eth_recv(f, sizeof f);
        if (len < 14) {
            eth_link_task();
            continue;
        }
        uint32_t t = g_ms - t0;
        uint16_t et = (uint16_t)(((uint16_t)f[12] << 8) | f[13]);

        if (et == 0x0806u) {
            if (!f_arp || have_host || have_port || len < 14 + 28)
                continue;
            const uint8_t *a = f + 14;
            unsigned op = ((unsigned)a[6] << 8) | a[7];
            if (op == 1u)
                uart_printf(" %5u ARP  who has %u.%u.%u.%u tell %u.%u.%u.%u\r\n",
                            (unsigned)t, a[24], a[25], a[26], a[27],
                            a[14], a[15], a[16], a[17]);
            else if (op == 2u)
                uart_printf(" %5u ARP  %u.%u.%u.%u is at "
                            "%02x:%02x:%02x:%02x:%02x:%02x\r\n",
                            (unsigned)t, a[14], a[15], a[16], a[17],
                            a[8], a[9], a[10], a[11], a[12], a[13]);
            else
                uart_printf(" %5u ARP  op %u len %d\r\n", (unsigned)t, op, len);
            shown++;
            continue;
        }
        if (et != 0x0800u) {
            if (f_all && !have_host && !have_port) {
                uart_printf(" %5u ETH  type %04x len %d\r\n",
                            (unsigned)t, et, len);
                shown++;
            }
            continue;
        }
        if (!f_ip)
            continue;

        const uint8_t *ip = f + 14;
        uint32_t ihl = (uint32_t)(ip[0] & 0x0Fu) * 4u;
        uint32_t tot = ((uint32_t)ip[2] << 8) | ip[3];
        if ((ip[0] >> 4) != 4u || ihl < 20u || tot < ihl ||
            tot > (uint32_t)len - 14u)
            continue;
        if (((((uint32_t)ip[6] << 8) | ip[7])) & 0x3FFFu)   /* fragments */
            continue;
        uint32_t l4 = tot - ihl;
        const uint8_t *p = ip + ihl;
        if (have_host &&
            !(addr4_eq(ip + 12, host) || addr4_eq(ip + 16, host)))
            continue;

        if (ip[9] == 1u) {
            if (!f_icmp || l4 < 8u || have_port)
                continue;
            unsigned type = p[0], code = p[1];
            if (type == 8u || type == 0u)
                uart_printf(" %5u ICMP %s %u.%u.%u.%u -> %u.%u.%u.%u "
                            "id %04x seq %u\r\n",
                            (unsigned)t, type == 8u ? "echo-req" : "echo-rep",
                            ip[12], ip[13], ip[14], ip[15],
                            ip[16], ip[17], ip[18], ip[19],
                            ((unsigned)p[4] << 8) | p[5],
                            ((unsigned)p[6] << 8) | p[7]);
            else
                uart_printf(" %5u ICMP type %u code %u len %u\r\n",
                            (unsigned)t, type, code, (unsigned)(l4 - 8u));
        } else if (ip[9] == 6u) {
            if (!f_tcp || l4 < 20u)
                continue;
            uint32_t thl = (uint32_t)(p[12] >> 4) * 4u;
            if (thl < 20u || l4 < thl)
                continue;
            if (have_port &&
                ((((unsigned)p[0] << 8) | p[1]) != want_port) &&
                ((((unsigned)p[2] << 8) | p[3]) != want_port))
                continue;
            char fl[8];
            sniff_flags(fl, p[13]);
            uart_printf(" %5u TCP  %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u [%s] len %u\r\n",
                        (unsigned)t, ip[12], ip[13], ip[14], ip[15],
                        ((unsigned)p[0] << 8) | p[1],
                        ip[16], ip[17], ip[18], ip[19],
                        ((unsigned)p[2] << 8) | p[3], fl,
                        (unsigned)(l4 - thl));
        } else if (ip[9] == 17u) {
            if (!f_udp || l4 < 8u)
                continue;
            if (have_port &&
                ((((unsigned)p[0] << 8) | p[1]) != want_port) &&
                ((((unsigned)p[2] << 8) | p[3]) != want_port))
                continue;
            uart_printf(" %5u UDP  %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u len %u\r\n",
                        (unsigned)t, ip[12], ip[13], ip[14], ip[15],
                        ((unsigned)p[0] << 8) | p[1],
                        ip[16], ip[17], ip[18], ip[19],
                        ((unsigned)p[2] << 8) | p[3],
                        (unsigned)(l4 - 8u));
        } else {
            if (have_port || (!f_all && !word_is(filter, "ip")))
                continue;
            uart_printf(" %5u IP   proto %u %u.%u.%u.%u -> %u.%u.%u.%u len %u\r\n",
                        (unsigned)t, ip[9],
                        ip[12], ip[13], ip[14], ip[15],
                        ip[16], ip[17], ip[18], ip[19], (unsigned)(l4));
        }
        shown++;
    }
    if (shown >= 200u)
        uart_puts("sniff: stopped after 200 frames\r\n");
    uart_printf("sniff: %u frames\r\n", shown);
    return 0;
}

int cmd_ifconfig(int argc, char **argv)
{
    uint8_t v[4];

    if (argc >= 3) {
        if (parse_ip(argv[2], v) != 0) {
            uart_puts("usage: ifconfig [ip|mask|gw|dns a.b.c.d]\r\n");
            return 1;
        }
        if (argv[1][0] == 'i' && argv[1][1] == 'p')
            net_set_ip(v);
        else if (argv[1][0] == 'm')
            net_set_mask(v);
        else if (argv[1][0] == 'g')
            net_set_gateway(v);
        else if (argv[1][0] == 'd')
            net_set_dns(v);
        else {
            uart_puts("usage: ifconfig [ip|mask|gw|dns a.b.c.d]\r\n");
            return 1;
        }
    } else if (argc == 2) {
        if (parse_ip(argv[1], v) != 0) {
            uart_puts("usage: ifconfig [ip|mask|gw|dns a.b.c.d]\r\n");
            return 1;
        }
        net_set_ip(v);
    }

    const uint8_t *m = net_mac();
    const uint8_t *ip = net_ip();
    const uint8_t *mask = net_mask();
    const uint8_t *gw = net_gateway();
    const uint8_t *dns = net_dns();
    uint32_t rxo, rxd, txo, txe, arp, icmp, other;

    eth_stats(&rxo, &rxd, &txo, &txe);
    net_counters(&arp, &icmp, &other);

    uart_printf("mac  %02x:%02x:%02x:%02x:%02x:%02x\r\n",
                m[0], m[1], m[2], m[3], m[4], m[5]);
    uart_printf("ip   %u.%u.%u.%u\r\n", ip[0], ip[1], ip[2], ip[3]);
    uart_printf("mask %u.%u.%u.%u\r\n", mask[0], mask[1], mask[2], mask[3]);
    uart_printf("gw   %u.%u.%u.%u\r\n", gw[0], gw[1], gw[2], gw[3]);
    uart_printf("dns  %u.%u.%u.%u\r\n", dns[0], dns[1], dns[2], dns[3]);
    uart_printf("link %s\r\n", eth_link_up() ? "up" : "down");
    uart_printf("rx %u (drop %u)  tx %u (err %u)  kick %u\r\n",
                (unsigned)rxo, (unsigned)rxd, (unsigned)txo, (unsigned)txe,
                (unsigned)eth_link_kicks());
    uart_printf("arp %u  icmp %u  other %u\r\n",
                (unsigned)arp, (unsigned)icmp, (unsigned)other);
    return 0;
}

/* Send a 64-byte frame with a known pattern and see whether it comes back. */
static int loop_try(int use_mac_lm)
{
    static uint8_t frame[64];
    static uint8_t back[1600];
    uint8_t mac[6];
    int n, got = -1;
    uint32_t t0;
    uint32_t mac_old = REG32(MAC_BASE);
    uint16_t bmcr = 0;

    eth_get_mac(mac);
    for (int i = 0; i < 6; i++) {
        frame[i] = mac[i];
        frame[6 + i] = mac[i];
    }
    frame[12] = 0x88;
    frame[13] = 0xB5;
    for (int i = 14; i < (int)sizeof frame; i++)
        frame[i] = (uint8_t)(i * 7 + 3);

    while (eth_recv(back, sizeof back) >= 0) {}

    if (use_mac_lm) {
        REG32(MAC_BASE) = mac_old | MAC_CONFIG_LM;
    } else {
        bmcr = mdio_read(0, 0);
        mdio_write(0, 0, (uint16_t)(bmcr | 0x4000)); /* PHY loopback */
    }

    if (eth_send(frame, sizeof frame) != 0) {
        uart_puts("  send failed\r\n");
        goto out;
    }

    t0 = g_ms;
    while (g_ms - t0 < 300u) {
        n = eth_recv(back, sizeof back);
        if (n >= 0) {
            got = n;
            break;
        }
    }

    if (got < 0) {
        uart_printf("  nothing came back (macdbgr %08x dmasr %08x)\r\n",
                    (unsigned)REG32(0x40028034u), (unsigned)REG32(0x40029014u));
    } else {
        int same = got >= (int)sizeof frame;
        for (int i = 0; same && i < (int)sizeof frame; i++)
            if (back[i] != frame[i])
                same = 0;
        uart_printf("  got %d bytes, %s\r\n", got,
                    same ? "identical" : "DIFFERENT");
    }

out:
    REG32(MAC_BASE) = mac_old;
    if (!use_mac_lm)
        mdio_write(0, 0, bmcr);
    return got;
}

int cmd_ethtest(int argc, char **argv)
{
    int n = 8;
    int ok_phy = 0, ok_mac = 0;

    if (argc >= 2) {
        n = 0;
        for (const char *p = argv[1]; *p >= '0' && *p <= '9'; p++)
            n = n * 10 + (*p - '0');
        if (n < 1) n = 1;
    }
    if (n > 200) n = 200;

    for (int i = 0; i < n; i++)
        if (loop_try(0) == 64) ok_phy++;
    for (int i = 0; i < n; i++)
        if (loop_try(1) == 64) ok_mac++;

    uart_printf("phy loopback %d/%d\r\n", ok_phy, n);
    uart_printf("mac loopback %d/%d\r\n", ok_mac, n);
    return 0;
}

/* Measure the RMII REF_CLK on PA1 (50 MHz when the PHY and its crystal
 * are healthy). PA1 is ETH_REF_CLK (AF11) in normal operation and
 * TIM2_CH2 (AF1), so TIM2 is put in external clock mode 1 and counts
 * incoming edges. The pin is restored afterwards; the MAC loses its clock
 * only for the duration of the window. */
int cmd_refclk(int argc, char **argv)
{
    unsigned ms = (argc >= 2) ? decarg(argv[1]) : 2000u;
    if (ms < 100u || ms > 10000u)
        ms = 2000u;

    uint32_t base = 0x40020000u;          /* GPIOA */
    uint32_t moder = GPIO_MODER(base), ospeed = GPIO_OSPEEDR(base);
    uint32_t pupdr = GPIO_PUPDR(base), afrl = GPIO_AFRL(base);

    RCC_APB1ENR |= 1u;                    /* TIM2 */
    (void)RCC_APB1ENR;

    /* Timers clock 180 MHz instead of 90 MHz (DCKCFGR1.TIMPRE), so the
       synchronizer samples the 50 MHz input fast enough to count it. */
    uint32_t dck = REG32(RCC_BASE + 0x8Cu);
    REG32(RCC_BASE + 0x8Cu) = dck | (1u << 24);
    (void)REG32(RCC_BASE + 0x8Cu);

    GPIO_MODER(base) = (GPIO_MODER(base) & ~(3u << 2)) | (2u << 2);
    GPIO_OSPEEDR(base) |= (3u << 2);
    GPIO_PUPDR(base) &= ~(3u << 2);
    GPIO_AFRL(base) = (GPIO_AFRL(base) & ~(0xFu << 4)) | (1u << 4);  /* AF1 */

    uint32_t tim = 0x40000000u;           /* TIM2 */
    REG32(tim + 0x00) = 0;                /* CR1: stopped */
    REG32(tim + 0x08) = 0x0067u;          /* SMCR: TS=TI2FP2, SMS=ext clock 1 */
    REG32(tim + 0x18) = 0x0100u;          /* CCMR1: CC2S=01, TI2 input */
    REG32(tim + 0x20) = 0x0010u;          /* CCER: capture enable ch2 */
    REG32(tim + 0x14) = 1u;               /* EGR: UG */
    REG32(tim + 0x24) = 0;                /* CNT */
    REG32(tim + 0x28) = 0;                /* PSC */
    REG32(tim + 0x00) = 1u;               /* CEN */

    uint32_t t0 = g_ms;
    while (g_ms - t0 < ms) {}
    uint32_t cnt = REG32(tim + 0x24);
    uint32_t el = g_ms - t0;
    REG32(tim + 0x00) = 0;
    REG32(RCC_BASE + 0x8Cu) = dck;

    GPIO_MODER(base) = moder;
    GPIO_OSPEEDR(base) = ospeed;
    GPIO_PUPDR(base) = pupdr;
    GPIO_AFRL(base) = afrl;
    RCC_APB1ENR &= ~1u;

    uint32_t khz = el ? cnt / el : 0;     /* edges per ms = kHz */
    uart_printf("refclk: %u edges in %u ms = %u.%03u MHz "
                "(nominal 50.000; HSI16 timebase reads ~49.2)\r\n",
                (unsigned)cnt, (unsigned)el, khz / 1000u, khz % 1000u);
    return 0;
}

int cmd_rxpin(int argc, char **argv)
{
    int loop = (argc >= 2 && argv[1][0] == 'l');
    uint16_t bmcr = 0;
    static uint8_t frm[64];

    uint32_t a_moder = REG32(0x40020000u), a_pupdr = REG32(0x4002000Cu);
    uint32_t c_moder = REG32(0x40020800u), c_pupdr = REG32(0x4002080Cu);

    REG32(0x40020000u) &= ~(3u << 14);
    REG32(0x4002000Cu) &= ~(3u << 14);
    REG32(0x40020800u) &= ~((3u << 8) | (3u << 10));
    REG32(0x4002080Cu) &= ~((3u << 8) | (3u << 10));

    if (loop) {
        uint8_t mac[6];
        eth_get_mac(mac);
        for (int i = 0; i < 6; i++) { frm[i] = mac[i]; frm[6 + i] = mac[i]; }
        frm[12] = 0x88; frm[13] = 0xB5;
        for (int i = 14; i < 64; i++) frm[i] = (uint8_t)(i * 5 + 1);
        bmcr = mdio_read(0, 0);
        mdio_write(0, 0, (uint16_t)(bmcr | 0x4000)); /* PHY loopback */
    }

    for (int round = 0; round < 3; round++) {
        uint32_t t0 = g_ms, n4 = 0, n5 = 0, n7 = 0;
        if (loop)
            for (int k = 0; k < 8; k++)
                eth_send(frm, sizeof frm);
        uint32_t p4 = (REG32(0x40020810u) >> 4) & 1u;
        uint32_t p5 = (REG32(0x40020810u) >> 5) & 1u;
        uint32_t p7 = (REG32(0x40020010u) >> 7) & 1u;

        while (g_ms - t0 < 1000u) {
            uint32_t v4 = (REG32(0x40020810u) >> 4) & 1u;
            uint32_t v5 = (REG32(0x40020810u) >> 5) & 1u;
            uint32_t v7 = (REG32(0x40020010u) >> 7) & 1u;
            if (v4 != p4) { n4++; p4 = v4; }
            if (v5 != p5) { n5++; p5 = v5; }
            if (v7 != p7) { n7++; p7 = v7; }
        }
        uart_printf("rxd0 %u  rxd1 %u  crs_dv %u\r\n",
                    (unsigned)n4, (unsigned)n5, (unsigned)n7);
    }

    if (loop)
        mdio_write(0, 0, bmcr);
    REG32(0x40020000u) = a_moder;
    REG32(0x4002000Cu) = a_pupdr;
    REG32(0x40020800u) = c_moder;
    REG32(0x4002080Cu) = c_pupdr;
    return 0;
}
static void arp_dump_cache(void)
{
    static struct net_arp_show tab[8];
    unsigned cnt = net_arp_table(tab, 8);
    if (!cnt)
        uart_puts("arp: cache empty\r\n");
    for (unsigned i = 0; i < cnt; i++) {
        uint32_t ttl = (tab[i].ttl_ms + 500u) / 1000u;
        uart_printf(" %u.%u.%u.%u  %02x:%02x:%02x:%02x:%02x:%02x  ttl %u s\r\n",
                    tab[i].ip[0], tab[i].ip[1], tab[i].ip[2], tab[i].ip[3],
                    tab[i].mac[0], tab[i].mac[1], tab[i].mac[2],
                    tab[i].mac[3], tab[i].mac[4], tab[i].mac[5],
                    (unsigned)ttl);
    }
    if (cnt)
        uart_printf("arp: %u entries\r\n", cnt);
}

int cmd_arp(int argc, char **argv)
{
    static uint8_t rx[1600];
    uint8_t ip[4];
    uint8_t f[64];
    const uint8_t *m = net_mac();
    const uint8_t *me = net_ip();
    uint32_t t0;
    int n;

    if (argc < 2 || word_is(argv[1], "-a") || word_is(argv[1], "a")) {
        arp_dump_cache();
        return 0;
    }
    if (parse_host(argv[1], ip) != 0) {
        uart_puts("usage: arp [host|-a]\r\n");
        return 1;
    }

    for (int i = 0; i < 64; i++)
        f[i] = 0;
    for (int i = 0; i < 6; i++) {
        f[i] = 0xFF;
        f[6 + i] = m[i];
    }
    f[12] = 0x08;
    f[13] = 0x06;
    uint8_t *a = f + 14;
    a[0] = 0;
    a[1] = 1;
    a[2] = 0x08;
    a[3] = 0x00;
    a[4] = 6;
    a[5] = 4;
    a[6] = 0;
    a[7] = 1; /* request */
    for (int i = 0; i < 6; i++)
        a[8 + i] = m[i];
    for (int i = 0; i < 4; i++)
        a[14 + i] = me[i];
    for (int i = 0; i < 4; i++)
        a[24 + i] = ip[i];

    if (eth_send(f, 42) != 0) {
        uart_puts("send failed\r\n");
        return 1;
    }
    uart_printf("arp request for %u.%u.%u.%u sent\r\n", ip[0], ip[1], ip[2], ip[3]);

    for (t0 = g_ms; g_ms - t0 < 1500u;) {
        n = eth_recv(rx, sizeof rx);
        if (n < 42)
            continue;
        if (rx[12] == 0x08 && rx[13] == 0x06 && rx[14 + 7] == 2) {
            const uint8_t *r = rx + 14;
            uart_printf("reply from %u.%u.%u.%u  mac %02x:%02x:%02x:%02x:%02x:%02x\r\n",
                        r[14], r[15], r[16], r[17],
                        r[8], r[9], r[10], r[11], r[12], r[13]);
            return 0;
        }
    }
    uart_puts("no arp reply in 1.5 s\r\n");
    return 1;
}

static const char *sock_state_name(uint8_t state)
{
    switch (state) {
    case NET_SOCK_STATE_LISTEN:      return "LISTEN";
    case NET_SOCK_STATE_ESTABLISHED: return "ESTABLISHED";
    case NET_SOCK_STATE_UDP:         return "UDP";
    default:                         return "?";
    }
}

int cmd_netstat(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    const uint8_t *m = net_mac();
    const uint8_t *ip = net_ip();
    const uint8_t *mask = net_mask();
    const uint8_t *gw = net_gateway();
    const uint8_t *dns = net_dns();
    uint32_t rxo, rxd, txo, txe, arp, icmp, other;

    eth_stats(&rxo, &rxd, &txo, &txe);
    net_counters(&arp, &icmp, &other);

    uart_printf("mac  %02x:%02x:%02x:%02x:%02x:%02x\r\n",
                m[0], m[1], m[2], m[3], m[4], m[5]);
    uart_printf("ip   %u.%u.%u.%u/%u.%u.%u.%u  gw %u.%u.%u.%u  dns %u.%u.%u.%u  link %s\r\n",
                ip[0], ip[1], ip[2], ip[3],
                mask[0], mask[1], mask[2], mask[3],
                gw[0], gw[1], gw[2], gw[3],
                dns[0], dns[1], dns[2], dns[3],
                eth_link_up() ? "up" : "down");
    uart_printf("frames rx %u (drop %u) tx %u (err %u) kick %u; arp %u icmp %u other %u\r\n",
                (unsigned)rxo, (unsigned)rxd, (unsigned)txo, (unsigned)txe,
                (unsigned)eth_link_kicks(), (unsigned)arp, (unsigned)icmp,
                (unsigned)other);

    uart_puts("arp table:\r\n");
    arp_dump_cache();

    static struct net_sock_info sk[8];
    unsigned n = net_sock_table(sk, 8);
    uart_printf("sockets: %u\r\n", n);
    for (unsigned i = 0; i < n; i++) {
        char local[24], remote[24];
        snprintf(local, sizeof local, "%u.%u.%u.%u:%u",
                 ip[0], ip[1], ip[2], ip[3], sk[i].lport);
        if (sk[i].rport || sk[i].rip[0] || sk[i].rip[1] ||
            sk[i].rip[2] || sk[i].rip[3])
            snprintf(remote, sizeof remote, "%u.%u.%u.%u:%u",
                     sk[i].rip[0], sk[i].rip[1], sk[i].rip[2], sk[i].rip[3],
                     sk[i].rport);
        else
            snprintf(remote, sizeof remote, "*:*");
        uart_printf(" %-3s %-21s -> %-21s %-11s rx %u tx %u ttl %u s\r\n",
                    sk[i].proto == NET_SOCK_PROTO_TCP ? "tcp" : "udp",
                    local, remote, sock_state_name(sk[i].state),
                    (unsigned)sk[i].rx_bytes, (unsigned)sk[i].tx_bytes,
                    (unsigned)((sk[i].ttl_ms + 500u) / 1000u));
    }
    return 0;
}

int cmd_pins(int argc, char **argv)
{
    uint32_t step = (argc >= 2) ? decarg(argv[1]) : 0u;
    uint32_t secs = (argc >= 3) ? decarg(argv[2]) : 1u;

    uint32_t a_moder = REG32(0x40020000u), a_pupdr = REG32(0x4002000Cu);
    uint32_t c_moder = REG32(0x40020800u), c_pupdr = REG32(0x4002080Cu);

    REG32(0x40020000u) &= ~(3u << 14);
    REG32(0x4002000Cu) &= ~(3u << 14);
    REG32(0x40020800u) &= ~((3u << 8) | (3u << 10));
    REG32(0x4002080Cu) &= ~((3u << 8) | (3u << 10));

    if (step) {
        uint32_t t0 = g_ms, next = t0, n = 0, hi = 0, edges = 0;
        uint32_t prev = (REG32(0x40020010u) >> 7) & 1u;
        if (!secs)
            secs = 1u;
        while (g_ms - t0 < secs * 1000u) {
            if ((int32_t)(g_ms - next) >= 0) {
                uint32_t v = (REG32(0x40020010u) >> 7) & 1u;
                if (v != prev) { edges++; prev = v; }
                hi += v; n++;
                next += step;
            }
        }
        uart_printf("PA7(CRS_DV) step %u ms: %u/%u high, %u edges in %u ms\r\n",
                    (unsigned)step, (unsigned)hi, (unsigned)n,
                    (unsigned)edges, (unsigned)(g_ms - t0));
    } else {
        unsigned a7 = 0, c4 = 0, c5 = 0;
        for (int i = 0; i < 400; i++) {
            uint32_t c = REG32(0x40020810u);
            uint32_t a = REG32(0x40020010u);
            a7 += (a >> 7) & 1u;
            c4 += (c >> 4) & 1u;
            c5 += (c >> 5) & 1u;
        }
        uart_printf("PA7(CRS_DV)=%u/400  PC4(RXD0)=%u/400  PC5(RXD1)=%u/400\r\n",
                    a7, c4, c5);
    }

    REG32(0x40020000u) = a_moder;
    REG32(0x4002000Cu) = a_pupdr;
    REG32(0x40020800u) = c_moder;
    REG32(0x4002080Cu) = c_pupdr;
    return 0;
}
int cmd_flapfix(int argc, char **argv)
{
    if (argc >= 2)
        eth_flapfix = (argv[1][0] != '0');
    uart_printf("flapfix %s (PHY link restart after a 3 s receive stall)\r\n",
                eth_flapfix ? "on" : "off");
    return 0;
}
int cmd_link(int argc, char **argv)
{
    if (argc >= 2)
        eth_link_auto = (argv[1][0] != '0');
    uart_printf("link auto %s", eth_link_auto ? "on" : "off");
    uart_printf("  (link %s)\r\n", eth_link_up() ? "up" : "down");
    return 0;
}
int cmd_anmon(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? (unsigned)argv[1][0] - '0' : 10u;

    eth_link_auto = 0;
    mdio_write(0, 18, 0x60E0);
    mdio_write(0, 0, 0x8000);
    for (uint32_t t = g_ms; g_ms - t < 50u;)
        if (!(mdio_read(0, 0) & 0x8000u))
            break;
    mdio_write(0, 4, 0x01E1);
    mdio_write(0, 0, 0x3300); /* autoneg on + restart */

    uart_puts("anmon: counting FLP pages for a while (MDIO only)\r\n");

    unsigned pages = 0, energy = 0, samples = 0;
    uint32_t t0 = g_ms;
    while (g_ms - t0 < secs * 1000u) {
        uint16_t exp = mdio_read(0, 6);   /* bit1 = page received (LH) */
        if (exp & 0x0002u)
            pages++;
        if (mdio_read(0, 17) & 0x0002u)   /* ENERGYON */
            energy++;
        samples++;
        for (volatile uint32_t d = 0; d < 20000u; d++) {}
    }

    uart_printf("samples %u  pages %u  energyon %u/%u\r\n",
                samples, pages, energy, samples);
    uart_printf("bmsr %04x reg5 %04x reg6 %04x reg31 %04x\r\n",
                mdio_read(0, 1), mdio_read(0, 5), mdio_read(0, 6),
                mdio_read(0, 31));
    return 0;
}
static void mac_speed(int speed100, int full)
{
    uint32_t cfg = (1u << 3) | (1u << 2);  /* TE | RE */
    if (speed100)
        cfg |= (1u << 14); /* FES */
    if (full)
        cfg |= (1u << 11); /* DM */
    REG32(0x40028000u) = cfg;
}

/* Link status is latched-low in BMSR: read twice for the live level. */
static int phy_link_bit(void)
{
    (void)mdio_read(0, 1);
    return (mdio_read(0, 1) & 0x0004u) != 0;
}

/* After auto-negotiation completes, set the MAC to the resolved speed and
 * duplex reported by PSCSR HCDSPEED. Returns 1 when it was applied. */
static int mac_follow_hcdspeed(void)
{
    uint16_t st = mdio_read(0, 31);
    if (!(st & 0x1000u) || !phy_link_bit())  /* not done or no link */
        return 0;
    switch ((st >> 2) & 7u) {
    case 1: mac_speed(0, 0); return 1;  /* 10M half */
    case 5: mac_speed(0, 1); return 1;  /* 10M full */
    case 2: mac_speed(1, 0); return 1;  /* 100M half */
    case 6: mac_speed(1, 1); return 1;  /* 100M full */
    default: return 0;
    }
}

int cmd_sweep(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    static const struct { uint16_t bmcr; int s100; int full; const char *name; } t[] = {
        { 0x0000, 0, 0, "10M half"   },
        { 0x0100, 0, 1, "10M full"   },
        { 0x2000, 1, 0, "100M half"  },
        { 0x2100, 1, 1, "100M full"  },
        { 0x3300, 0, 0, "autoneg"    },
    };

    eth_link_auto = 0;

    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        uint32_t r0, d0, t0, e0, r1, d1, t1, e1;
        int is_an = (t[i].bmcr & 0x1000u) != 0;

        REG32(0x40028000u) = 0;        /* stop MAC while the PHY changes */
        eth_stats(&r0, &d0, &t0, &e0);

        mdio_write(0, 18, 0x60E0);
        mdio_write(0, 0, 0x8000);
        for (uint32_t k = g_ms; g_ms - k < 50u;)
            if (!(mdio_read(0, 0) & 0x8000u))
                break;
        mdio_write(0, 4, 0x01E1);
        mdio_write(0, 0, t[i].bmcr);
        if (!is_an)
            mac_speed(t[i].s100, t[i].full);

        uint32_t w = g_ms, poll = 0;
        while (g_ms - w < 3500u) {
            if (is_an && (!poll || g_ms - poll >= 50u)) {
                poll = g_ms;
                mac_follow_hcdspeed();
            }
            net_poll();
        }

        eth_stats(&r1, &d1, &t1, &e1);
        int link = phy_link_bit();
        uart_printf("%-9s bmsr %04x reg31 %04x  rx +%u  frames %u/%u\r\n",
                    t[i].name, (uint16_t)(mdio_read(0, 1) | (link ? 4 : 0)),
                    mdio_read(0, 31),
                    (unsigned)(r1 - r0), (unsigned)r1, (unsigned)d1);
    }
    return 0;
}
int cmd_mac(int argc, char **argv)
{
    int fes = (argc > 1 && argv[1][0] == '1');
    int dm = (argc > 2 && argv[2][0] == '1');

    eth_link_auto = 0;
    REG32(0x40028000u) = 0;
    mdio_init();
    /* Set the PHY and the MAC together, otherwise the two disagree. */
    mdio_write(0, 0, fes ? (dm ? 0x2100 : 0x2000) : (dm ? 0x0100 : 0x0000));
    mac_speed(fes, dm);
    uart_printf("mac+phy %s %s-duplex\r\n", fes ? "100M" : "10M",
                dm ? "full" : "half");
    return 0;
}
int cmd_linkstat(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    unsigned up = 0, n = 0, edges = 0;
    int prev = -1;

    uint32_t t0 = g_ms;
    while (g_ms - t0 < 3000u) {
        /* BMSR link is latched-low: the first read clears the latch and
           the second returns the current level. Reading once makes the
           result alternate and reports a bogus 1 kHz toggle. */
        (void)mdio_read(0, 1);
        int v = (mdio_read(0, 1) & 0x0004u) ? 1 : 0;
        for (volatile uint32_t d = 0; d < 300u; d++) {}
        if (v)
            up++;
        if (prev >= 0 && v != prev)
            edges++;
        prev = v;
        n++;
    }
    uart_printf("link up %u/%u (%u.%u%%), %u transitions in 3 s\r\n",
                up, n, n ? (up * 1000u) / n / 10u : 0,
                n ? (up * 1000u) / n % 10u : 0, edges);
    return 0;
}
int cmd_rxrate(int argc, char **argv)
{
    unsigned secs = (argc >= 2) ? (unsigned)(argv[1][0] - '0') : 3u;
    static uint8_t buf[1600];
    uint32_t r0, d0, t0_, e0, r1, d1, t1, e1;
    uint32_t frames = 0;

    eth_stats(&r0, &d0, &t0_, &e0);
    uint32_t t = g_ms;
    while (g_ms - t < secs * 1000u)
        while (eth_recv(buf, sizeof buf) >= 0)
            frames++;

    eth_stats(&r1, &d1, &t1, &e1);
    uart_printf("rx %u in %us (%u drops)\r\n",
                frames, secs, (unsigned)(d1 - d0));
    return 0;
}
/* Read the same PHY registers many times. Constant values must never
   change; if they do, the bit-banged MDIO link is unreliable and every
   earlier "the link bit flaps" reading is suspect. */
int cmd_mdioscan(int argc, char **argv)
{
    unsigned n = (argc >= 2) ? (unsigned)(argv[1][0] - '0') : 5u;
    if (n < 1) n = 1;
    if (n > 9) n = 9;
    n *= 1000u;

    uint16_t id1 = mdio_read(0, 2), id2 = mdio_read(0, 3);
    uint16_t bmcr = mdio_read(0, 0);
    unsigned bad1 = 0, bad2 = 0, bad0 = 0, up = 0;

    /* 0xffff is the idle level of the bus, not a register value: the old
       version compared reads against each other, so a dead bus (always
       0xffff) looked perfect. */
    if (id1 == 0xFFFFu) {
        uart_puts("mdio dead: every register reads 0xffff, no PHY answers\r\n");
        return 1;
    }

    for (unsigned i = 0; i < n; i++) {
        if (mdio_read(0, 2) != id1) bad1++;
        if (mdio_read(0, 3) != id2) bad2++;
        if (mdio_read(0, 0) != bmcr) bad0++;
        (void)mdio_read(0, 1);
        if (mdio_read(0, 1) & 0x0004u) up++;
    }

    uart_printf("mdio %u reads: id1 %04x bad %u, id2 %04x bad %u, bmcr %04x bad %u\r\n",
                n, id1, bad1, id2, bad2, bmcr, bad0);
    uart_printf("bmsr link high %u/%u\r\n", up, n);
    return 0;
}

int cmd_modesweep(int argc, char **argv)
{
    static uint8_t buf[1600];
    static const struct { uint16_t bmcr; int s100; int full; const char *name; } t[] = {
        { 0x0000, 0, 0, "10M half"  },
        { 0x0100, 0, 1, "10M full"  },
        { 0x2000, 1, 0, "100M half" },
        { 0x2100, 1, 1, "100M full" },
        { 0x3300, 0, 0, "autoneg"   },
    };

    eth_link_auto = 0;

    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        unsigned up = 0, n = 0, edges = 0, frames = 0;
        int prev = -1;
        int is_an = (t[i].bmcr & 0x1000u) != 0;

        REG32(0x40028000u) = 0;        /* stop MAC while the PHY changes */
        mdio_write(0, 18, 0x60E0);
        mdio_write(0, 0, 0x8000);
        for (uint32_t k = g_ms; g_ms - k < 50u;)
            if (!(mdio_read(0, 0) & 0x8000u))
                break;
        mdio_write(0, 4, 0x01E1);
        mdio_write(0, 0, t[i].bmcr);
        if (!is_an)
            mac_speed(t[i].s100, t[i].full);

        uint32_t t0 = g_ms, poll = 0;
        while (g_ms - t0 < 15000u) {
            if (is_an && (!poll || g_ms - poll >= 50u)) {
                poll = g_ms;
                mac_follow_hcdspeed();
            }
            int v = phy_link_bit();
            if (v) up++;
            if (prev >= 0 && v != prev) edges++;
            prev = v;
            n++;
            while (eth_recv(buf, sizeof buf) >= 0)
                frames++;
            for (volatile uint32_t d = 0; d < 4000u; d++) {}
        }

        uart_printf("%-9s link %u/%u = %u%%  transitions %u  frames %u\r\n",
                    t[i].name, up, n, n ? (up * 100u / n) : 0u, edges, frames);
    }
    return 0;
}