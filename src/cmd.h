#ifndef CMD_H
#define CMD_H

typedef int (*cmd_fn)(int argc, char **argv);

typedef struct {
    const char *name;
    const char *usage;
    const char *help;
    cmd_fn fn;
} cmd_t;

extern const cmd_t cmd_table[];
extern const unsigned cmd_table_len;

const cmd_t *cmd_find(const char *name);

/* network commands, each in its own file */
int cmd_mii(int argc, char **argv);
int cmd_tdr(int argc, char **argv);
int cmd_ping(int argc, char **argv);
int cmd_traceroute(int argc, char **argv);
int cmd_mtr(int argc, char **argv);
int cmd_sniff(int argc, char **argv);
int cmd_tcping(int argc, char **argv);
int cmd_tcpscan(int argc, char **argv);
int cmd_tcprate(int argc, char **argv);
int cmd_udprate(int argc, char **argv);
int cmd_lldp(int argc, char **argv);
int cmd_arpscan(int argc, char **argv);
int cmd_wol(int argc, char **argv);
int cmd_dns(int argc, char **argv);
int cmd_sntp(int argc, char **argv);
int cmd_dhcp(int argc, char **argv);
int cmd_tftp(int argc, char **argv);
int cmd_tcpecho(int argc, char **argv);
int cmd_httpget(int argc, char **argv);
int cmd_udpsend(int argc, char **argv);
int cmd_udplisten(int argc, char **argv);
int cmd_tcpserve(int argc, char **argv);
int cmd_httppost(int argc, char **argv);
int cmd_phyerr(int argc, char **argv);
int cmd_linkmon(int argc, char **argv);
int cmd_loopback(int argc, char **argv);
int cmd_anprobe(int argc, char **argv);
int cmd_ifconfig(int argc, char **argv);
int cmd_ethtest(int argc, char **argv);
int cmd_rxpin(int argc, char **argv);
int cmd_refclk(int argc, char **argv);
int cmd_arp(int argc, char **argv);
int cmd_netstat(int argc, char **argv);
int cmd_pins(int argc, char **argv);
int cmd_flapfix(int argc, char **argv);
int cmd_link(int argc, char **argv);
int cmd_anmon(int argc, char **argv);
int cmd_sweep(int argc, char **argv);
int cmd_mac(int argc, char **argv);
int cmd_linkstat(int argc, char **argv);
int cmd_rxrate(int argc, char **argv);
int cmd_modesweep(int argc, char **argv);
int cmd_mdioscan(int argc, char **argv);

#endif
