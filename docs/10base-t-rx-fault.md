# 10BASE-T receive fault on NUCLEO-F767ZI (STM32F767ZI + LAN8742A)

Date: 2026-12-19
Firmware: bare-metal console, repository `https://github.com/a5021/nucleo-f767zi-net`, commit `ec70470`.
Board: ST NUCLEO-F767ZI, MCU STM32F767ZIT6 (chipid 0x451), PHY LAN8742A.
PHY ID registers: PHYID1 = `0x0007`, PHYID2 = `0xC131` (LAN8742A revision 1).
PHY address 0 on the board MDIO bus. Console on USART3 (ST-LINK VCP), 115200 8N1.

## Short description

The LAN8742A on this board does not receive any Ethernet frames on its
10BASE-T receiver. 100BASE-TX works in both directions on the same cable,
connector, magnetics, MDI pins, RMII pins and STM32 MAC/DMA. The 10BASE-T
transmitter also works. The 10BASE-T digital path works in internal PHY and
MAC loopback. Only reception of 10BASE-T frames from the wire fails.

This is not a configuration/register problem as far as documented LAN8742A
registers go: every control bit relevant to speed, duplex, auto-negotiation,
Auto-MDIX, polarity, power-down, EDPD, far loopback, TDR and WoL interface
disable has been checked. The remaining suspect is the 10BASE-T receive
analog/digital front end inside the LAN8742A (10M squelch / energy detect,
10M clock recovery PLL, Manchester decoder, carrier-sense state machine).

## Current test setup

- Board firmware default: forced 100M half (`phy_start` writes PHY soft reset,
  `BMCR = 0x2000`, `SCSIR = 0x8000`; `eth_link_task` forces MAC+PHY).
- For 10M tests: board command `mac 0 1` (forced 10M full) or `mac 0 0`
  (forced 10M half); `mac 1 1` (forced 100M full); `mac 1 0` (forced 100M half).
- Host PC: Windows, Realtek PCIe GbE Family Controller, direct cable to the
  Nucleo RJ45. Adapter manually set in Device Manager to **10 Mbps Full Duplex**
  (`SpeedDuplex = 2`), EEE/Green Ethernet/Power Saving disabled. It was also
  tested earlier at 10 Mbps Half Duplex. Changing adapter properties from
  PowerShell with `Set-NetAdapterAdvancedProperty` fails with access denied
  (no admin rights), so settings are changed manually.
- Board IPv4 in the tests: `169.254.187.1/16`, PC link-local address on the
  same `/16`. Host UDP flood to `169.254.255.255:5001` and WOL broadcast
  frames were used as 10M traffic.
- All commands below are firmware console commands; `mii` reads/writes PHY
  registers, `mii w 0 0100` etc. Register 0 is BMCR, 1 BMSR, 4 ANAR, 5 LPA,
  6 ANER, 17 MCSR, 18 SPECIAL_MODES, 27 SCSIR, 31 SPEC_CTRL_STS. MMD access
  is done through `mii w d/e/d`.

## Observed behaviour

### 1. 10BASE-T link detection is inconsistent

After a cold power cycle (full USB power removal for ~10 s) the PHY resets to
`BMCR=0x2000`, `BMSR=0x7809`, `ANAR=0x01E1`, `LPA=0x0001`, `ANER=0x0064`,
`MCSR=0x0000`, `SPECIAL_MODES=0x60E0` (MODE=111), `SCSIR=0x800B`,
`reg31=0x0048`. After an MCU-only reset earlier the same registers read
`ANAR=0x01A1`, `EDPD=0x0041`, `MCSR=0x0000`, `SPECIAL_MODES=0x6000`; the full power cycle
confirmed that the hardware straps latch MODE=111 correctly.

Forcing 10M full or 10M half with the PC forced to 10M:

- In several runs `BMSR` becomes `0x780D` (link bit set). During this state no
  frame is ever received. Link can stay up for tens of seconds and then drop
  on its own while the PC adapter still reports `Up / Connected / 10 Mbps /
  Full Duplex`; after that, repeated `mac 0 1`, PHY soft reset or mode
  changes can leave `BMSR=0x7809` indefinitely.
- In other runs the same forced-10M commands leave `BMSR=0x7809` (link down)
  permanently, with `ENERGYON=0` and no reaction even to thousands of frames
  from the PC. Link-up vs link-down is marginal/non-deterministic.
- In one fresh cold-boot run `mac 0 1` set link (`BMSR=0x780D`) for more than
  10 s with `ENERGYON=0`, then the link dropped spontaneously before a 2 s
  broadcast flood; during the link-up interval `CRS_DV` was `400/400` and
  `RXD=0/0` as usual.

During a 10M flood (11529 UDP broadcast frames over ~4 s) 20 consecutive
samples of `BMSR` showed link = 0 every time, `ENERGYON` = 0 every time,
MMC RX deltas = 0, and RMII pins `RXD0/RXD1/CRS_DV = 0/0/0`.

### 1a. Controlled `CRS_DV` / carrier behaviour

Measurements of the RMII pins (`pins` command samples PA7/PC4/PC5 400 times)
in controlled states:

| State | BMSR/link | ENERGYON | CRS_DV (PA7) | RXD0/RXD1 |
|---|---|---|---|---|
| 10M half, link up, idle (PC connected, silent) | `0x780D`, link 1 | 1 (or 0 in one run) | `400/400` | `0/0` |
| 10M half, link up, 1731-frame flood | `0x780D`, link 1 | 1 | `400/400` | `0/0` |
| 10M full, link up, idle | `0x780D`, link 1 | 1 (or 0) | `400/400` | `0/0` |
| 10M full, link up, 1674-frame flood | `0x780D`, link 1 | 1 | `400/400` | `0/0` |
| 10M full, link up, transition half -> full without PHY reset | `0x780D`, link 1 | 1 | `400/400` | `0/0` |
| 10M full, link up, after PHY soft reset in half then full | `0x780D`, link 1 | 1 | `400/400` | `0/0` |
| 10M full, PHY power-down (`BMCR=0x0900`) | `0x7809`, link 0 | 0 | `0/400` | `0/0` |
| 10M full, link up, Ethernet cable unplugged | `0x780D` for ~1.4 s, then `0x7809`, link 0 | 1 -> 0 | `400/400` -> `0/400` | `0/0` |
| 100M full (no compatible partner) | `0x7809`, link 0 | 0 | `0/400` | `0/0` |
| 10M full after spontaneous link drop (PC still connected) | `0x7809`, link 0 | 0 | `0/400` | `0/0` |

Key points from this table:

- `CRS_DV` is not electrically free-running: unplugging the cable and PHY
  power-down both bring it to 0. It is asserted only while the PHY reports a
  10M link up (and briefly after carrier loss before the link bit clears).
- The stuck-high `CRS_DV` is identical in 10M half and 10M full, with and
  without PHY soft reset, idle and under flood.
- The link can drop spontaneously while the PC still reports a valid 10M
  full-duplex connection.
- One run showed `SCSIR` changing from `0x800B` to `0x801B` after traffic
  (`XPOL` bit 4 = 1, "reversed polarity" per datasheet). Other runs read
  `XPOL=0` (including later runs with `SCSIR=0xA00B` in MDIX). Reversed
  polarity is normally auto-corrected by the 10M RX block; this observation
  was not consistently reproducible and is recorded as an anomaly, not a
  conclusion.

### 1b. Time-resolved `CRS_DV` sampling (link up, PC forced 10M full)

The `pins` command now accepts an optional sample interval and duration:
`pins [step_ms] [secs]` samples PA7 once per `step_ms` (and reports high
count, total samples, and level transitions). With link up (`BMSR=0x780D`,
`ENERGYON=1`) and no traffic:

- `pins 1 1`: `1001/1001 high, 0 edges in 1000 ms`
- `pins 10 1`: `101/101 high, 0 edges in 1000 ms`
- `pins 100 1`: `11/11 high, 0 edges in 1000 ms`
- `rxpin` (tight-loop edge counter, 3 x 1 s): `rxd0 0 rxd1 0 crs_dv 0` each second
- During a 2 s UDP broadcast flood (6761 frames):
  - `pins 1 2`: `2001/2001 high, 0 edges in 2000 ms`
  - `pins 10 2`: `201/201 high, 0 edges in 2000 ms`
  - `BMSR` stayed `0x780D`, `MCSR` stayed `0x0002` (`ENERGYON=1`), link up.

So within a link-up interval `CRS_DV` is continuously high (no brief
deassertions, no NLP-width pulses visible at 1 ms or in the tight-loop edge
counter). This matches the PHY holding carrier for the entire link-up state
while `RXD[1:0]` remain zero.

### 2. When link is up, 10M receive never works

Measured with link up (`BMSR=0x780D`, `reg31=0x0054` = 10M full):

- `CRS_DV` (PA7) is stuck high: 400/400 samples in every state (idle, 3
  spaced frames, continuous flood of 2374-4066 frames, MDI, MDIX).
- `RXD0` (PC4) and `RXD1` (PC5) never toggle: 0/400 samples during flood.
- In PHY power-down (`BMCR=0x0900`) `CRS_DV` goes to 0/400, and at 100M
  `CRS_DV` is also 0/400. So the PA7 output driver is not electrically stuck;
  the 10M receiver state machine itself asserts carrier permanently.
- `ENERGYON` (MCSR bit 1) reads 0 while `CRS_DV` is stuck high.
- MAC MMC counters during a 1 s flood: `rx crc 0, align 0, good unicast 0`.
  STM32 MAC sees no receive frame at all.
- The PHY's own Wake-on-LAN receive MAC (MMD device 3, register 32784 WUCSR,
  broadcast detector `BCST_EN` bit 0) is set; after 2374-11529 broadcast frames
  from the PC on the wire, `BCAST_FR` (bit 4) remains 0. In internal 10M PHY
  loopback the same detector sets `BCAST_FR=1`. So even the PHY's internal
  receive logic never sees a valid frame from the wire.
- In 10M half duplex, transmit descriptors stall: `TDES0.OWN` never clears.
  This is consistent with the MAC waiting forever for carrier deassertion
  because `CRS_DV` is stuck high.

### 3. 10M transmit and 100M work

- 10M TX from the board reaches the PC: WOL magic/broadcast packets from
  `169.254.187.1:5000` arrive on the PC (PC `ReceivedBroadcastPackets`
  increments, payload received), and earlier `udpsend` worked.
- 100BASE-TX full duplex and half duplex work on the same cable and the same
  pins: bidirectional load tests with 1472-byte UDP
  - one-way board -> PC: 23660/23660 datagrams, 0 loss, 56.6 Mbit/s;
  - direct full/full echo: 56.8 Mbit/s each direction, 0 loss, rx CRC delta 0;
  - direct half/half echo: 40.7 Mbit/s each direction, 0 loss;
  - forced full against switch/partner half: ~50% loss (duplex mismatch only).
- The 12 network commands (`lldp`, `udprate`, `arpscan`, `wol`, `dns`, `sntp`,
  `dhcp`, `tftp`, `tcpecho`, `httpget`, `traceroute`, `sniff`, etc.) were
  verified live at 100M.
- Earlier forced-10M through a switch also produced zero received frames, so
  the failure is not specific to the PC NIC.

### 4. Autonegotiation never works

- AN enabled with ANAR `0x01E1`, `0x01A1`, or `0x0041` (10M full only):
  `LPA=0x0001`, `ANER=0x0064` (no extended status, no page received),
  `BMSR.Autodone=0`, link never comes up.
- `anprobe`/`modesweep` showed the same result earlier: no FLP page is ever
  decoded. So the FLP receiver is dead or not receiving, consistent with a
  10BASE-T analog path fault.

### 5. Digital loopback passes

- `loopback phy10 3`: sent 3, got 3, match 3, crc 0, align 0, txgood 3.
- `loopback mac 3`: sent 3, got 3, match 3, crc 0, align 0, txgood 3.
- Earlier `loopback phy10 5/5`, `loopback mac 5/5`, `loopback phy 5/5` passed.
This proves STM32 MAC, DMA, descriptors, RMII signals and the PHY's digital
10M MII path are functional. Only the analog/wire 10M receive path fails.

## Register and configuration checks performed

PHY (LAN8742A) registers read after reset and in 10M modes:

| Register | Observed | Meaning / note |
|---|---|---|
| 0 BMCR | `0x2000` default, `0x0100` forced 10M full, `0x0000` 10M half, `0x0900` power-down | speed/duplex/AN/loopback/power-down all exercised |
| 1 BMSR | `0x7809` (link down), `0x780D` (link up, AN complete clear) | link bit depends on whether link came up |
| 2/3 PHYID | `0x0007` / `0xC131` | LAN8742A rev 1
| 4 ANAR | `0x01E1` after cold boot (and after MODE change), `0x01A1` after MCU-only reset earlier, `0x0041` tested | all AN advertisements tried
| 5 LPA | `0x0001` | no partner page decoded
| 6 ANER | `0x0064` | no page received
| 17 MCSR | `0x0000` after cold boot and in 10M | EDPWRDOWN=0, FARLOOPBACK=0, ALTINT=0; `ENERGYON` mostly reads 0
| 18 SPECIAL_MODES | `0x60E0` after cold boot; `0x6000`/`0x6080` after MCU-only resets earlier; wrote `0x60E0` (MODE=111) + soft reset | no effect on 10M RX
| 27 SCSIR | `0x800B` (MDI, Auto-MDIX off, XPOL=0); `0xA00B` (MDIX) tested; `0x801B` (XPOL=1) seen after one traffic run | no effect on RX
| 31 SPEC_CTRL_STS | `0x0048` default, `0x0054` in 10M full | HCDSPEED reflects forced mode, Autodone=0
| 25 TDR_CTRL | `0x0000` | TDR off always
| 22 (0x16) reserved | `0x0000` | unused |
| 24 TDR_PATTERN | `0x9B9D` default | not used
| 28 CABLE_LEN | `0x0000` | not used

MMD registers checked:

- dev 3 reg 32784 `WUCSR`: reads `0x0000`/`0x0001` (interface disable bit 15 = 0,
  flags clear). With `BCST_EN=1`, loopback sets `BCAST_FR=1`; wire flood
  leaves `BCAST_FR=0`.
- dev 3 reg 32868 `MCFGR`: `0x1000` (default nPME delay).
- dev 30 reg 5 `Devices Present`: `0x0088` (TDR/dev30 present).
- dev 30 reg 8: `0x8000` (vendor status, always responds).

STM32 MAC checks:

- `MACCR` (`0x40028000`) read via pyocd: `0x0000880C` or `0x0000800C`
  (TE/RE/duplex bits as configured). Runtime rewrite of `MACCR` with `0x880C`
  (Zephyr #107024 / ST errata 2.16.6 workaround for 10M RX after forced speed
  change) had no effect; RX stayed zero.
- `SYSCFG_PMC` RMII selected, pins PA1/PA7/PC4/PC5/PB13/PG11/PG13 in AF11.
- 50 MHz RMII `REF_CLK` measured on PA1: ~49.18 MHz using HSI16 timebase
  (nominal 50 MHz, HSI16 tolerance explains the difference); same as during
  working 100M.

PHY MODE strap note:

- After a full USB power cycle `reg18` reads `0x60E0` (MODE=111) and
  `reg4=0x01E1`, matching the board strap defaults. After MCU-only resets
  during earlier experiments `reg18` sometimes read `0x6000`/`0x6080`
  (MODE=000/100), likely because the PHY was not power-cycled and retained
  state from earlier register tests. Writing `0x60E0` + PHY software reset
  did not change the 10M RX result; the cold-boot result confirms the straps
  themselves are sampled correctly.

PC side:

- Realtek PCIe GbE, forced 10 Mbps Full Duplex (`SpeedDuplex = 2`), EEE=0,
  Green Ethernet=0, PowerSavingMode=0, WakeOnMagicPacket=0.
- PC NIC statistics confirm sends: `SentBroadcastPackets` increased by 66 and
  `SentBytes` by ~9.6 MB in an earlier flood; Python flood sent 2374-11529
  frames. Board received zero.
- PC receives board 10M traffic (WOL/udpsend), so the cable/PC 10M path works.

## What was eliminated and why

- **Cable, RJ45, magnetics, MDI pins (TXP/TXN/RXP/RXN), RMII lines, STM32
  pins**: 100BASE-TX works error-free in both directions on exactly the same
  external path, and 10M TX and 10M loopbacks work. A fault in a shared pin or
  input buffer would also break 100BASE-TX.
- **Auto-MDIX / polarity / MDI-MDIX**: forcing MDI (`SCSIR=0x8000`) and MDIX
  (`0xA000`), and reading XPOL=0, made no difference; 100M works on the same
  twisted pair and crossover, and 10M TX works, so the pair mapping and
  polarity are right for TX.
- **Power-down / EDPD / far loopback / TDR / interface disable**: all checked
  off or toggled; no effect.
- **PC 10M transmit**: PC NIC counters and earlier switch tests confirm frames
  leave the PC at 10M; the PHY's internal WoL broadcast MAC (which receives
  after the analog front end) sees none of them, so the frames are lost before
  or inside the PHY's 10M receive path.
- **STM32 MAC/DMA/clock**: loopback mac and loopback phy10 pass; 100M RX works;
  MAC MMC counters show zero RX during flood; MACCR rewrite (by debugger) did
  not help. Note: a full in-firmware MAC errata sequence (write TE/RE, wait
  >=1 ms, read back, rewrite, then start DMA) was not exercised; it is
  unlikely to be the cause because 10M TX, 10M loopback and 100M RX use the
  same MAC start path, and the PHY WoL detector independently misses wire
  frames.
- **Register settings for 10M RX**: LAN8742A has no documented 10M receiver
  gain/PLL/equalizer control bits. Speed/duplex/AN/MDIX/power-down/loopback are
  the only relevant controls and were tried.

## Working hypothesis

The failure is in the LAN8742A 10BASE-T receive section, upstream of the MII
and separate from the 100BASE-TX receive chain. `CRS_DV` is not stuck in the
pin driver: it deasserts when the cable is unplugged or the PHY is powered
down, so the carrier assertion is tied to the PHY's 10M link/carrier state.
Within the PHY, candidates in order of plausibility:

1. 10BASE-T clock recovery / PLL does not lock to the incoming Manchester
   stream (no decoded data, no end-of-frame detection, carrier-sense state
   machine stays asserted, `CRS_DV` stuck high).
2. 10BASE-T Manchester decoder / carrier-sense / squelch state machine is
   damaged (would explain `CRS_DV` stuck high with `ENERGYON=0`, RXD never
   valid, and no link pulses decoded).
3. 10M squelch/energy-detect comparator marginal: fails to validate valid
   frames while still allowing some link states; the intermittent link-up vs
   link-down and absence of FLP reception fit a marginal analog block.
4. ESD/latch-up or factory defect in the 10BASE-T RX analog block. Separate
   10M/100M analog blocks inside the PHY explain why 100M is perfect while
   10M RX is dead.

Not yet proven: replacement board/PHY, oscilloscope on RXP/RXN, logic analyzer
on RMII. No second NUCLEO-F767ZI and no oscilloscope are available.

## Useful reproduction commands (firmware console)

```
mac 0 1                 # force PHY+MAC 10M full
mac 0 0                 # force 10M half
mac 1 1                 # force 100M full (working state)
ifconfig                # counters: rx/tx, arp/icmp/other
mii 0                   # BMCR
mii 1                   # BMSR
mii 11                  # MCSR (ENERGYON bit 1)
mii 12                  # SPECIAL_MODES
mii 1b                  # SCSIR
mii 1f                  # SPEC_CTRL_STS
pins                    # PA7/PC4/PC5 level counts over 400 samples
pins 1 1                # sample PA7 (CRS_DV) every 1 ms for 1 s; prints high count and edges
pins 10 2               # same every 10 ms for 2 s (also 100)
rxpin                   # RMII RX pin transitions
phyerr 1                # link/energy duty, MMC RX/TX counters, PHY regs
linkmon                 # per-second link/ENERGYON trace
loopback phy10 3        # internal 10M PHY loopback
loopback mac 3          # internal MAC loopback
anprobe                 # restart autonegotiation and log LPA/ANER
```

Host side helper scripts used during tests (temporary):
`tools/f767con.py` (console client), plus temporary flood/register scripts
in `C:\Users\mr.smith\AppData\Local\Temp\opencode\` (`recheck_10m.py`,
`recheck_regs.py`, `test_rxpin_10m.py`, `test_10m_flood.py`).

## Current state

The board is forced to 10M full (`BMCR=0x0100`, `SCSIR=0xA00B` MDIX,
`XPOL=0`) and currently reports 10M link up (`BMSR=0x780D`,
`MCSR=0x0002`), with `CRS_DV=400/400`, `RXD0/RXD1=0/0`, and `rx 0`. The PC
adapter remains forced to 10 Mbps full duplex. Firmware was rebuilt and
flashed with the `pins [step_ms] [secs]` diagnostic extension (commit not
yet made); host tests still pass (`make host-test`). Temporary test scripts
are in `C:\Users\mr.smith\AppData\Local\Temp\opencode\`
(`time_resolved.py`, `recheck_controls.py`, `cold_boot_read.py`,
`cold_boot_wol2.py`, `monitor_unplug.py`, `monitor_unplug_fast.py`).

## Search terms

`LAN8742A 10BASE-T receive not working`, `LAN8742A 10Mbps no receive`,
`LAN8742A CRS_DV stuck high 10M`, `LAN8742A 10BASE-T receiver dead`,
`LAN8742A ENERGYON 0 link up`, `LAN8742A errata 10BASE-T`,
`LAN8720A 10Mbps receive problem` (same PHY family), `SMSC LAN8742 10BASE-T
squelch/PLL`, `STM32 RMII 10Mbps receive CRS_DV stuck`, `10BASE-T receiver
Manchester decoder fails but 100BASE-TX works`, `LAN8742A WoL broadcast
detector no frames`.
