#include <stdint.h>
#include "cmd.h"
#include "bsp.h"
#include "history.h"
#include "util.h"
#include "regs.h"
#include "adc.h"

extern uint32_t _seth, _eeth, _sbss, _ebss, _estack;

static int cmd_help(int argc, char **argv)
{
    if (argc < 2) {
        for (unsigned i = 0; i < cmd_table_len; i++)
            uart_printf("  %-10s %s\r\n", cmd_table[i].name, cmd_table[i].help);
        return 0;
    }
    const cmd_t *c = cmd_find(argv[1]);
    if (!c) {
        uart_printf("help: no such command: %s\r\n", argv[1]);
        return 1;
    }
    uart_printf("%s\r\n  usage: %s\r\n  %s\r\n", c->name, c->usage, c->help);
    return 0;
}

static int cmd_ver(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uart_printf("build %s %s\r\n", __DATE__, __TIME__);
    uart_printf("idcode %08x\r\n", (unsigned)DBGMCU_IDCODE);
    return 0;
}

static int cmd_echo(int argc, char **argv)
{
    for (int i = 1; i < argc; i++)
        uart_printf("%s%s", argv[i], i + 1 < argc ? " " : "\r\n");
    if (argc < 2)
        uart_puts("\r\n");
    return 0;
}

static int cmd_history(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    for (int i = 0; i < hist_count(); i++)
        uart_printf("%3d  %s\r\n", i + 1, hist_get(i));
    return 0;
}

static int cmd_clear(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uart_puts("\033[2J\033[H");
    return 0;
}

static int cmd_uptime(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uint32_t ms = g_ms;
    uart_printf("up %u.%03u s\r\n", (unsigned)(ms / 1000u), (unsigned)(ms % 1000u));
    return 0;
}

static int cmd_vdd(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uint32_t mv = 0, raw = 0;

    if (vdd_mv(&mv, &raw) != 0) {
        uart_puts("vdd: ADC read failed\r\n");
        return 1;
    }
    uart_printf("vdd: %u mV (%u.%02u V), vrefint raw %u\r\n",
                mv, mv / 1000u, (mv / 10u) % 100u, raw);
    return 0;
}

static int cmd_mem(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uart_printf("bss   %6u B  %08x..%08x\r\n",
                (unsigned)((uintptr_t)&_ebss - (uintptr_t)&_sbss),
                (unsigned)(uintptr_t)&_sbss, (unsigned)(uintptr_t)&_ebss);
    uart_printf("eth   %6u B  %08x..%08x\r\n",
                (unsigned)((uintptr_t)&_eeth - (uintptr_t)&_seth),
                (unsigned)(uintptr_t)&_seth, (unsigned)(uintptr_t)&_eeth);
    uart_printf("stack top %08x (DTCM end)\r\n", (unsigned)(uintptr_t)&_estack);
    return 0;
}

static int cmd_reset(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    uart_puts("resetting...\r\n");
    __asm volatile("dsb" ::: "memory");
    SCB_AIRCR = (0x5FAu << 16) | (1u << 2);
    for (;;)
        __asm volatile("wfi");
    return 0;
}

const cmd_t cmd_table[] = {
    {"help", "help [cmd]", "list commands or show help for one", cmd_help},
    {"ver", "ver", "build info and device id", cmd_ver},
    {"echo", "echo [args...]", "print arguments", cmd_echo},
    {"history", "history", "show command history", cmd_history},
    {"clear", "clear", "clear the screen", cmd_clear},
    {"uptime", "uptime", "time since reset", cmd_uptime},
    {"vdd", "vdd", "measure the 3.3 V rail through VREFINT", cmd_vdd},
    {"mem", "mem", "show memory layout", cmd_mem},
    {"mii", "mii [reg]|[w reg val]", "dump or poke LAN8742A PHY registers", cmd_mii},
    {"tdr", "tdr", "TDR cable test: open/short and distance per pair", cmd_tdr},
    {"ping", "ping a.b.c.d [count]", "send ICMP echo requests", cmd_ping},
    {"traceroute", "traceroute a.b.c.d [max hops]", "ICMP traceroute: routers reply with TTL exceeded", cmd_traceroute},
    {"mtr", "mtr host [rounds] [max hops]", "per-hop loss and RTT statistics (ICMP)", cmd_mtr},
    {"sniff", "sniff [secs] [all|arp|ip|icmp|tcp|udp] [host a.b.c.d] [port N]", "passively print incoming frame headers", cmd_sniff},
    {"tcping", "tcping a.b.c.d port [count]", "open and close a TCP port", cmd_tcping},
    {"tcpscan", "tcpscan host first[-last] [timeout_ms]", "scan a TCP port range", cmd_tcpscan},
    {"tcprate", "tcprate tx|rx host port [secs]", "TCP throughput test to a PC peer", cmd_tcprate},
    {"udprate", "udprate tx a.b.c.d [port] [secs] | rx [port] [secs]", "UDP throughput test", cmd_udprate},
    {"lldp", "lldp [secs]", "show LLDP from the switch: chassis, port, VLAN", cmd_lldp},
    {"arpscan", "arpscan a.b.c.d [count] [ms]", "find hosts by ARP replies", cmd_arpscan},
    {"wol", "wol aa:bb:cc:dd:ee:ff [ip] [port] [count]", "send a Wake-on-LAN magic packet", cmd_wol},
    {"dns", "dns <name> [server] [port]", "resolve a name to an IPv4 address over UDP/53", cmd_dns},
    {"sntp", "sntp [server]", "read the UTC time from an SNTP server (UDP/123)", cmd_sntp},
    {"dhcp", "dhcp", "get an address by DHCP and apply it", cmd_dhcp},
    {"tftp", "tftp get|put ip file [port|text...]", "TFTP client: get prints the file, put uploads text", cmd_tftp},
    {"tcpecho", "tcpecho a.b.c.d port [text...]", "TCP echo round-trip on one connection", cmd_tcpecho},
    {"httpget", "httpget a.b.c.d [port] [path]", "HTTP/1.0 GET, prints response and status code", cmd_httpget},
    {"httppost", "httppost a.b.c.d [port] path [text...]", "HTTP/1.0 POST with a text body", cmd_httppost},
    {"udpsend", "udpsend a.b.c.d port text...", "send one UDP datagram", cmd_udpsend},
    {"udplisten", "udplisten [port] [secs] [bg]", "print incoming UDP datagrams or run a background listener", cmd_udplisten},
    {"tcpserve", "tcpserve [port] [secs] [bg]", "echo server: accept one TCP connection and echo (bg = background)", cmd_tcpserve},
    {"phyerr", "phyerr [secs]", "PHY/MAC error counters: link duty, MMC, symbol errors", cmd_phyerr},
    {"linkmon", "linkmon [secs]", "one line per second: link/energy duty, edges, runs, BCR", cmd_linkmon},
    {"loopback", "loopback [mac|phy|off] [count]", "internal loopback test, compare returned frames", cmd_loopback},
    {"anprobe", "anprobe [secs]", "restart autoneg (100M full only) and log regs 0/1/5/6", cmd_anprobe},
    {"ifconfig", "ifconfig [ip]", "show or set the IPv4 address", cmd_ifconfig},
    {"ethtest", "ethtest [n]", "PHY/MAC loopback self-test, n tries each (default 8)", cmd_ethtest},
    {"rxpin", "rxpin", "count edges on the RMII receive pins", cmd_rxpin},
    {"refclk", "refclk [ms]", "measure the 50 MHz RMII REF_CLK on PA1 (TIM2)", cmd_refclk},
    {"arp", "arp <ip>|-a", "send one ARP request or show the ARP cache", cmd_arp},
    {"netstat", "netstat", "show interface, counters, ARP table and sockets", cmd_netstat},
    {"pins", "pins", "read levels of the RMII receive pins", cmd_pins},
    {"flapfix", "flapfix [0|1]", "restart the PHY link after a 3 s receive stall", cmd_flapfix},
    {"link", "link [0|1]", "stop or start the automatic PHY bring-up", cmd_link},
    {"anmon", "anmon [secs]", "count autoneg pages received (MDIO only)", cmd_anmon},
    {"sweep", "sweep", "try every PHY speed/duplex with a matching MAC", cmd_sweep},
    {"mac", "mac <fes> <dm>", "force PHY and MAC speed/duplex (100M/full = 1 1)", cmd_mac},
    {"linkstat", "linkstat", "measure PHY link duty cycle for 3 s", cmd_linkstat},
    {"rxrate", "rxrate [secs]", "count received frames for N seconds (DMA only)", cmd_rxrate},
    {"mdioscan", "mdioscan [n]", "re-read PHY id/BMCR n thousand times, count mismatches", cmd_mdioscan},
    {"modesweep", "modesweep", "15 s per PHY mode: link duty cycle and frames", cmd_modesweep},
    {"reset", "reset", "restart the MCU", cmd_reset},
};

const unsigned cmd_table_len = sizeof cmd_table / sizeof cmd_table[0];

const cmd_t *cmd_find(const char *name)
{
    for (unsigned i = 0; i < cmd_table_len; i++)
        if (strcmp(cmd_table[i].name, name) == 0)
            return &cmd_table[i];
    return 0;
}
