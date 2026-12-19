# nucleo-f767zi-net

Bare-metal console and Ethernet bring-up for the NUCLEO-F767ZI (STM32F767ZIT6).

No HAL, no CubeMX, no RTOS: own startup code, linker script, register-level
drivers for USART3, MDIO, the Ethernet MAC/DMA, ARP, ICMP and a raw TCP probe.

MIT licensed, see [LICENSE](LICENSE).

## Hardware

| item | value |
|---|---|
| board | NUCLEO-F767ZI (MB1137), STM32F767ZIT6, 2 MB flash, 512 KB SRAM |
| console | USART3 on PD8/PD9, exposed through the ST-LINK VCP, 115200 8N1 |
| PHY | onboard LAN8742A, RMII: PA1 REF_CLK, PA2 MDIO, PA7 CRS_DV, PC1 MDC, PC4 RXD0, PC5 RXD1, PG11 TX_EN, PG13 TXD0, PB13 TXD1 |
| flash | `pyocd flash -t stm32f767zi --format elf build/f767.elf` |

Both L1 caches are disabled: I-cache on this chip hangs the core.

## Build

```
make            # build/f767.elf, .bin, .hex
make flash      # flash with pyocd
make host-test  # five host simulations: line editor, TFTP, TCP, HTTP, old commands
```

Requires `arm-none-eabi-gcc`.

Live regression against the board on the LAN (COM11, local servers on the PC):

```
python tools/live_check.py [board_ip] [pc_ip] [gateway]
```

It runs 23 checks: link, ping, DNS, traceroute, ping by name, SNTP, tcpecho,
TFTP get/put, HTTP GET/POST, UDP send/listen, tcpserve, arp -a, mtr, tcpscan,
tcprate tx/rx, netstat/background sockets, sniff with host/port filter, DHCP.

## Console

Line editing with arrows, Home/End, Ctrl-A/E/U/K/W/L/C, a history ring and Tab
completion. `help` lists every command.

Shell commands: `help`, `ver`, `echo`, `history`, `clear`, `uptime`, `vdd`,
`mem`, `reset`.

Network commands:

| command | what it does |
|---|---|
| `ifconfig [ip\|mask\|gw\|dns a.b.c.d]` | show address, mask, gateway, DNS and counters, or set one field |
| `mii [reg]` / `mii w reg val` | dump the PHY register map, or write one register |
| `tdr` | TDR cable test: open/short per pair, distance is coarse (±5 m, 0 below resolution) |
| `ping host [count]` | ICMP echo requests (host name resolved through DNS), one silent retry per packet |
| `traceroute host [max hops]` | ICMP traceroute: increasing TTL, ICMP time-exceeded quotes the probe |
| `sniff [secs] [all\|arp\|ip\|icmp\|tcp\|udp] [host name|ip] [port N]` | passive frame printer for incoming traffic, first 200 matching frames |
| `tcping host port [count]` | open a TCP port (SYN), report open/refused/timeout, close with RST |
| `tcpscan host first[-last] [timeout_ms]` | scan a TCP port range (default 300 ms, max 1024 ports), print open and a summary |
| `tcprate tx\|rx host port [secs]` | TCP throughput against a PC sink/source (4 KB send window, 512 B MSS, default 5 s) |
| `mtr host [rounds] [max_hops]` | per-hop ICMP loss and RTT statistics (default 5 rounds, 30 hops) |
| `udprate tx host [port] [secs]` / `udprate rx [port] [secs]` | UDP throughput, 1472-byte datagrams, payload Mbit/s |
| `lldp [secs]` | show LLDP from the switch: chassis, port, system name, VLAN |
| `arpscan host [count] [ms]` | find hosts by ARP replies, print IP and MAC |
| `wol mac [host] [port] [count]` | send a Wake-on-LAN magic packet (UDP, default 255.255.255.255:9) |
| `dns name [server] [port]` | resolve a name to an IPv4 address over UDP/53 |
| `sntp [server]` | read the UTC time from an SNTP server (UDP/123) |
| `dhcp` | DISCOVER/REQUEST a lease and apply address, mask, gateway, DNS |
| `tftp get host file [port]` / `tftp put host file text...` | TFTP client (RFC 1350, octet): get prints the file plus an FNV-1a hash, put uploads the argument text |
| `tcpecho host port [text...]` | one TCP connection to an echo server: send text, print the echo, load with 512-byte segments |
| `httpget host [port] [path]` | HTTP/1.0 GET, prints headers and body, reports the status code, size and FNV-1a |
| `httppost host [port] path [text...]` | HTTP/1.0 POST with a text body (up to 511 bytes), response as for GET |
| `udpsend host port text...` | send one UDP datagram (local port 5304) |
| `udplisten [port] [secs] [bg]` | print incoming UDP datagrams on a port (default 5001, 5 s); `bg` binds a background socket |
| `tcpserve [port] [secs] [bg]` | passive TCP echo server, accepts one connection (default 5000, 15 s); `bg` serves in the background |
| `netstat` | interface, frame/ARP/ICMP counters, ARP table and socket table (background TCP/UDP sockets) |
| `phyerr [secs]` | PHY/MAC error counters: link duty, MMC rx CRC/alignment, symbol errors |
| `linkmon [secs]` | per-second link/energy duty, edges, up/down runs, reg 31 and BCR |
| `loopback [mac\|phy\|phy10\|off] [count]` | internal loopback (MAC, PHY 100M or PHY 10M), compare returned frames byte for byte |
| `anprobe [secs]` | restart autoneg advertising 100M full only, log BMSR/LPA/reg 6 |
| `arp [host]` / `arp -a` | send one ARP request and wait for a reply, or show the ARP cache with TTL |
| `link [0\|1]` | stop or start the automatic PHY bring-up |
| `linkstat` | PHY link duty cycle over 3 s |
| `mdioscan [n]` | re-read PHY id/BMCR n thousand times, count mismatches |
| `ethtest [n]` | MAC loopback, n frames |
| `flapfix [0\|1]` | restart the PHY link after a 3 s receive stall (off: measured harmful) |
| `rxrate [secs]` | frames received per second |
| `modesweep` | 15 s per PHY mode: link duty and frames |
| `mac fes dm` | force PHY and MAC speed/duplex together (e.g. `1 0` = 100M half) |
| `sweep` | try every PHY speed/duplex with a matching MAC |
| `anmon [secs]` | count autoneg pages received |
| `rxpin`, `pins [step_ms] [secs]` | edge counts/levels of the RMII receive pins; `pins` with args samples PA7 (`CRS_DV`) at the given interval |
| `refclk [ms]` | measure the 50 MHz RMII REF_CLK (PA1, TIM2 external clock) |

## Status

First working configuration, verified live on 2026-12-18 against a router
(gateway 192.168.64.1) and a PC (192.168.64.242):

- link 100% up at 100M half duplex (the partner's parallel-detection
  default); ICMP ping 3/3 to the gateway;
- DHCP lease applied (address, mask, gateway, DNS, lease time);
- DNS through the gateway, SNTP, TFTP get and put, TCP echo and HTTP GET
  (the router's page and a PC server) all pass;
- ping, traceroute, tcping, tcpecho, httpget and httppost accept a host name
  and resolve it through the configured DNS server; outgoing traffic uses an
  8-entry ARP cache with a 60 s TTL;
- `make host-test` passes five host simulations (line editor, TFTP, TCP,
  HTTP and the older commands); every transmitted frame's IPv4/ICMP/TCP/UDP
  checksum is verified, the stubs pad short frames to 60 bytes, and the DNS,
  DHCP, LLDP TLV, ARP/ICMP responder and 2^32 sequence wrap cases are covered;
- `tools/live_check.py` passes 23/23 checks against the board and the PC;
- load: one-way UDP 1472 B payload 56.6 Mbit/s (23660/23660 datagrams, 0 loss);
  simultaneous board-to-PC echo traffic 44.0 Mbit/s each way, 18413/18413
  datagrams delivered (0 loss) with the link in half duplex. Forced full
  duplex against the same switch lost 50% (11787/23585) under that
  bidirectional load - duplex mismatch with the partner's parallel detection.

Known limitation: on this unit the LAN8742A's 10BASE-T/FLP analog path does not
work. Auto-negotiation never receives a page (`LPA` stays `0x0001`, `ANER`
page-received 0, no AN interrupt bits), and forced 10M raises the link
bit but carries no frames; the 10M near-end loopback (`loopback phy10`) still
passes, so the 10M digital path is fine. 10BASE-T and auto-negotiation are
therefore out of scope for this board. The driver forces 100M half duplex
(matching the partner's parallel-detection default; forced full mismatched and
lost half the frames under bidirectional load) and disables Auto-MDIX
(`SCSIR`/reg 27 = `0x8000`, forced MDI) immediately at startup, with no
auto-negotiation wait. Auto-MDIX must stay off: in manual 100M
mode with Auto-MDIX on, the link rises for ~200 ms and drops while the
auto-MDIX crossover timer (~2 s) swaps pairs (10% link duty, 2/10 ping); with
it off the link is 100% and pings 10/10. See `src/eth.c`.
