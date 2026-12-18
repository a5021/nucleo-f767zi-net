/* STM32F7 Ethernet MAC + DMA, RMII, LAN8742A (NUCLEO-F767ZI).
 *
 * Bring-up order (see RM0410, "Ethernet" chapter):
 *   1. GPIO + SYSCFG: select RMII while the MAC is in reset / clock off
 *   2. PHY: soft reset, advertise everything, start autonegotiation
 *   3. MAC: DMA soft reset (needs the 50 MHz REF_CLK from the PHY!)
 *   4. descriptors, DMA bus mode, start DMA
 *   5. when the link comes up: copy speed/duplex from the PHY into the MAC,
 *      then enable the MAC transmitter/receiver
 *
 * Descriptors and buffers live in .eth_nocache (SRAM1): the ETH DMA cannot
 * reach DTCM, and SRAM1 is covered by MPU region 0 if the D-cache is enabled.
 */

#include "regs.h"
#include "bsp.h"
#include "eth.h"
#include "mdio.h"
#include "util.h"

#define ETH_MAC_BASE 0x40028000u
#define ETH_DMA_BASE 0x40029000u
#define SYSCFG_PMC   REG32(0x40013800u + 0x04u)
#define RCC_AHB1RSTR REG32(RCC_BASE + 0x10u)

#define MAC_CONFIG        0x0000u
#define MAC_FRAME_FILTER  0x0004u
#define MAC_ADDR0_HIGH    0x0040u
#define MAC_ADDR0_LOW     0x0044u

#define DMA_BUS_MODE      0x0000u
#define DMA_TX_POLL       0x0004u
#define DMA_RX_POLL       0x0008u
#define DMA_RX_LIST       0x000Cu
#define DMA_TX_LIST       0x0010u
#define DMA_STATUS        0x0014u
#define DMA_OP_MODE       0x0018u

#define MAC_CONFIG_RE     (1u << 2)
#define MAC_CONFIG_TE     (1u << 3)
#define MAC_CONFIG_DM     (1u << 11)
#define MAC_CONFIG_FES    (1u << 14)

#define MAC_ADDR_HIGH_AE  (1u << 31)   /* "always 1" for address 0 */
#define FF_PAM            (1u << 4)    /* pass all multicast */

#define DMA_SWR           (1u << 0)
#define DMA_BM_FB         (1u << 16)
#define DMA_BM_USP        (1u << 23)   /* separate RX/TX burst lengths */
#define DMA_BM_AAB        (1u << 25)
#define DMA_OP_SR         (1u << 1)
#define DMA_OP_ST         (1u << 13)
#define DMA_OP_FTF        (1u << 20)
#define DMA_OP_TSF        (1u << 21)
#define DMA_OP_RSF        (1u << 25)

#define DMA_STATUS_TBUS   (1u << 2)
#define DMA_STATUS_RBUS   (1u << 7)

#define RDES0_OWN         0x80000000u
#define RDES0_FL          (0x3FFFu << 16)
#define RDES0_ES          (1u << 15)
#define RDES0_FS          (1u << 9)
#define RDES0_LS          (1u << 8)
#define RDES1_RCH         (1u << 14)   /* second address chained */

#define TDES0_OWN         0x80000000u
#define TDES0_IC          (1u << 30)
#define TDES0_LS          (1u << 29)
#define TDES0_FS          (1u << 28)
#define TDES0_TCH         (1u << 20)   /* second address chained */

#define RX_RING  8u
#define TX_RING  4u
#define BUF_SIZE 1536u
#define FCS_LEN  4u

typedef struct {
    volatile uint32_t status;
    volatile uint32_t ctrl;
    volatile uint32_t addr;
    volatile uint32_t next;
} dma_desc_t;

static dma_desc_t rx_ring[RX_RING] __attribute__((section(".eth_nocache"), aligned(32)));
static dma_desc_t tx_ring[TX_RING] __attribute__((section(".eth_nocache"), aligned(32)));
static uint8_t rx_buf[RX_RING][BUF_SIZE] __attribute__((section(".eth_nocache"), aligned(32)));
static uint8_t tx_buf[TX_RING][BUF_SIZE] __attribute__((section(".eth_nocache"), aligned(32)));

int eth_link_auto = 1;
int eth_flapfix;

static uint32_t rx_idx;
static uint32_t tx_idx;
static uint8_t  mac_addr[6];
static uint32_t n_rx, n_rx_drop, n_tx, n_tx_err;
static uint32_t n_kick;
static int      link_is_up;

#define MAC(off) REG32(ETH_MAC_BASE + (off))
#define DMA(off) REG32(ETH_DMA_BASE + (off))

static void pin_af11(uint32_t base, unsigned pin)
{
    GPIO_MODER(base)   = (GPIO_MODER(base)   & ~(3u << (pin * 2))) | (2u << (pin * 2));
    GPIO_OSPEEDR(base) |= (3u << (pin * 2));          /* very high: 50 MHz RMII */
    GPIO_PUPDR(base)   &= ~(3u << (pin * 2));
    if (pin < 8)
        GPIO_AFRL(base) = (GPIO_AFRL(base) & ~(0xFu << (pin * 4))) | (11u << (pin * 4));
    else
        GPIO_AFRH(base) = (GPIO_AFRH(base) & ~(0xFu << ((pin - 8) * 4)))
                          | (11u << ((pin - 8) * 4));
}

/* PHY soft reset + autonegotiation start. Returns 0 on success. */
static int phy_start(void)
{
    uint16_t id1 = mdio_read(0, 2);
    if (id1 != 0x0007u)
        return -1;

    /* MODE[2:0] = 111 (all capable, autoneg on), PHYAD = 0 */
    mdio_write(0, 18, 0x60E0);
    mdio_write(0, 0, 0x8000); /* soft reset */

    uint32_t t = g_ms;
    for (;;) {
        uint16_t v = mdio_read(0, 0);
        if (v != 0xFFFFu && !(v & 0x8000u))
            break;
        if (g_ms - t > 500u)
            return -2;
    }

    mdio_write(0, 4, 0x01E1);  /* advertise 10/100, half+full */
    mdio_write(0, 0, 0x1200);  /* autoneg enable + restart */
    return 0;
}

int eth_init(const uint8_t mac[6])
{
    for (int i = 0; i < 6; i++)
        mac_addr[i] = mac[i];

    /* 1. GPIO + SYSCFG ------------------------------------------------ */
    RCC_AHB1ENR |= (1u << 0) | (1u << 1) | (1u << 2) | (1u << 6); /* GPIOA B C G */
    RCC_APB2ENR |= (1u << 14);                                     /* SYSCFG */
    (void)RCC_APB2ENR;

    /* MII_RMII_SEL may only change while the MAC is in reset / unclocked */
    RCC_AHB1ENR  &= ~(7u << 25);
    RCC_AHB1RSTR |= (1u << 25);
    SYSCFG_PMC   |= (1u << 23);

    pin_af11(0x40020000u, 1);  /* PA1  REF_CLK */
    pin_af11(0x40020000u, 7);  /* PA7  CRS_DV  */
    pin_af11(0x40020800u, 4);  /* PC4  RXD0    */
    pin_af11(0x40020800u, 5);  /* PC5  RXD1    */
    pin_af11(0x40020400u, 13); /* PB13 TXD1    */
    pin_af11(0x40021800u, 11); /* PG11 TX_EN   */
    pin_af11(0x40021800u, 13); /* PG13 TXD0    */
    /* PA2 (MDIO) and PC1 (MDC) stay GPIO: bit-banged in mdio.c */

    /* 2. PHY first, so that REF_CLK is running before the MAC reset ---- */
    mdio_init();
    int rc = phy_start();
    if (rc)
        return rc;

    /* 3. MAC clocks on, release reset, DMA soft reset ------------------- */
    RCC_AHB1ENR  |= (7u << 25);   /* ETHMAC, ETHMACTX, ETHMACRX */
    RCC_AHB1RSTR &= ~(1u << 25);
    (void)RCC_AHB1ENR;

    DMA(DMA_BUS_MODE) |= DMA_SWR;
    uint32_t t = g_ms;
    while (DMA(DMA_BUS_MODE) & DMA_SWR)
        if (g_ms - t > 100u)
            return -3;

    /* 4. DMA / MAC configuration ---------------------------------------- */
    /* PBL/RDP are the burst length in beats (1,2,4,8,16,32), NOT an index. */
    DMA(DMA_BUS_MODE) = DMA_BM_AAB | DMA_BM_FB | DMA_BM_USP
                        | (32u << 17)   /* RDP = 32 beats (rx) */
                        | (32u << 8);   /* PBL = 32 beats (tx) */

    /* MACA0HR = mac[5:4], MACA0LR = mac[3:0] (byte 0 in the lowest byte) */
    MAC(MAC_ADDR0_HIGH) = MAC_ADDR_HIGH_AE | ((uint32_t)mac[5] << 8) | mac[4];
    MAC(MAC_ADDR0_LOW)  = ((uint32_t)mac[3] << 24) | ((uint32_t)mac[2] << 16)
                          | ((uint32_t)mac[1] << 8) | mac[0];

    /* unicast to us + broadcast (default) + all multicast */
    MAC(MAC_FRAME_FILTER) = FF_PAM;

    for (uint32_t i = 0; i < RX_RING; i++) {
        rx_ring[i].status = RDES0_OWN;
        rx_ring[i].ctrl   = BUF_SIZE | RDES1_RCH;
        rx_ring[i].addr   = (uint32_t)(uintptr_t)rx_buf[i];
        rx_ring[i].next   = (uint32_t)(uintptr_t)&rx_ring[(i + 1u) % RX_RING];
    }
    for (uint32_t i = 0; i < TX_RING; i++) {
        tx_ring[i].status = TDES0_TCH;   /* chained, owned by the CPU */
        tx_ring[i].ctrl   = 0;
        tx_ring[i].addr   = (uint32_t)(uintptr_t)tx_buf[i];
        tx_ring[i].next   = (uint32_t)(uintptr_t)&tx_ring[(i + 1u) % TX_RING];
    }
    rx_idx = 0;
    tx_idx = 0;
    __asm volatile("dsb" ::: "memory");

    DMA(DMA_RX_LIST) = (uint32_t)(uintptr_t)rx_ring;
    DMA(DMA_TX_LIST) = (uint32_t)(uintptr_t)tx_ring;
    DMA(DMA_STATUS)  = 0xFFFFFFFFu;
    DMA(DMA_OP_MODE) = DMA_OP_TSF | DMA_OP_RSF | DMA_OP_FTF;
    DMA(DMA_OP_MODE) |= DMA_OP_ST | DMA_OP_SR;

    /* MAC TX/RX stay off until the link is up (eth_link_task) */
    link_is_up = 0;
    return 0;
}

void eth_get_mac(uint8_t out[6])
{
    for (int i = 0; i < 6; i++)
        out[i] = mac_addr[i];
}

/* BMSR link status is latched-low: read twice for the current state. */
static int phy_link(void)
{
    (void)mdio_read(0, 1);
    return (mdio_read(0, 1) & 0x0004u) != 0;
}

int eth_link_up(void)
{
    mdio_init();
    return phy_link();
}

int eth_tx_ready(void)
{
    return (MAC(MAC_CONFIG) & MAC_CONFIG_TE) != 0;
}

/* Non-blocking link supervision. Speed and duplex always come from the PHY
 * (reg 31 HCDSPEED), so this also works after parallel detection
 * (partner without autoneg => 10/100 half duplex). */
void eth_link_task(void)
{
    static uint32_t last;
    static uint32_t t_start;
    static int forced;
    static uint32_t rx_seen, rx_change, kick_at;
    static int kick_pending;

    if (!eth_link_auto)
        return;
    if (g_ms - last < 250u)
        return;
    last = g_ms;

    if (!t_start)
        t_start = g_ms;

    /* Autoneg is tried for 5 s. This PHY never decodes an FLP page from
       the switch (reg 6 page-received stays 0), so autoneg can never
       complete; the switch does accept forced 100BASE-TX full duplex
       through parallel detection. */
    if (!forced) {
        if (g_ms - t_start < 5000u) {
            int up = phy_link();
            if (up && !link_is_up) {
                uint32_t cfg = MAC(MAC_CONFIG);
                int speed100 = 0, full = 0;
                switch ((mdio_read(0, 31) >> 2) & 7u) {
                case 1: break;
                case 5: full = 1; break;
                case 2: speed100 = 1; break;
                case 6: speed100 = 1; full = 1; break;
                default: return;             /* not resolved yet */
                }
                cfg &= ~(MAC_CONFIG_FES | MAC_CONFIG_DM);
                if (speed100) cfg |= MAC_CONFIG_FES;
                if (full)     cfg |= MAC_CONFIG_DM;
                MAC(MAC_CONFIG) = cfg | MAC_CONFIG_TE | MAC_CONFIG_RE;
                link_is_up = 1;
            }
            /* Do not turn the MAC back off when the link bit drops: on this
               unit it flaps at a 10-30 % duty cycle and gating TE/RE on it
               kept the receiver dead most of the time. */
            return;
        }

        /* Manual 100M full with Auto-MDIX left enabled flaps: link comes
           up for ~200 ms, drops, and the auto-MDIX crossover timer
           (~2.2 s, the 1984 ms extension in ENCTR plus the base delay)
           swaps the pair before the next attempt - measured 100% link
           with SCSIR.AMDIXCTRL=1 forced MDI, 10% with Auto-MDIX on. */
        mdio_write(0, 27, 0x8000);   /* SCSIR: disable Auto-MDIX, force MDI */
        mdio_write(0, 0, 0x2100);    /* 100M full, autoneg off */
        {
            uint32_t cfg = MAC_CONFIG_TE | MAC_CONFIG_RE;
            switch ((mdio_read(0, 31) >> 2) & 7u) {
            case 1: break;
            case 5: cfg |= MAC_CONFIG_DM; break;
            case 2: cfg |= MAC_CONFIG_FES; break;
            default: cfg |= MAC_CONFIG_FES | MAC_CONFIG_DM;
            }
            MAC(MAC_CONFIG) = cfg;
        }
        link_is_up = 1;
        forced = 1;
        return;
    }

    /* Forced mode: the MAC stays enabled (the link bit of this unit flaps
       and gating TE/RE on it keeps the MAC off most of the time). The PHY
       also loses its link for seconds at a time while nothing on the wire
       changes; eth_flapfix arms a restart of the PHY link after a receive
       stall, off by default because an idle network looks the same. */
    if (!eth_flapfix)
        return;

    if (n_rx != rx_seen) {
        rx_seen = n_rx;
        rx_change = g_ms;
    } else if (n_rx && g_ms - rx_change >= 3000u && g_ms - rx_change < 60000u
               && !kick_pending && g_ms - kick_at >= 10000u) {
        mdio_write(0, 0, 0x8000);            /* PHY soft reset */
        uart_printf("eth: rx stall %u ms, restarting PHY link (kick %u)\r\n",
                    (unsigned)(g_ms - rx_change), (unsigned)(n_kick + 1u));
        kick_at = g_ms;
        kick_pending = 1;
        n_kick++;
    }

    if (kick_pending && g_ms - kick_at >= 40u) {
        mdio_write(0, 0, 0x2100);            /* 100M full, autoneg off */
        MAC(MAC_CONFIG) = MAC_CONFIG_TE | MAC_CONFIG_RE
                          | MAC_CONFIG_FES | MAC_CONFIG_DM;
        kick_pending = 0;
    }
}

int eth_send(const void *frame, uint32_t len)
{
    if (len > BUF_SIZE || !(MAC(MAC_CONFIG) & MAC_CONFIG_TE))
        return -1;

    dma_desc_t *d = &tx_ring[tx_idx];
    for (uint32_t spin = 0; spin < 200000u; spin++)
        if (!(d->status & TDES0_OWN))
            break;
    if (d->status & TDES0_OWN) {
        n_tx_err++;
        return -1;
    }

    memcpy(tx_buf[tx_idx], frame, len);
    d->ctrl = len & 0x1FFFu;
    d->addr = (uint32_t)(uintptr_t)tx_buf[tx_idx];
    __asm volatile("dsb" ::: "memory");
    d->status = TDES0_OWN | TDES0_IC | TDES0_FS | TDES0_LS | TDES0_TCH;
    __asm volatile("dsb" ::: "memory");

    /* if the DMA ran out of descriptors (TBUS) it sleeps until poked */
    DMA(DMA_STATUS)  = DMA_STATUS_TBUS;
    DMA(DMA_TX_POLL) = 1u;

    for (uint32_t spin = 0; spin < 200000u; spin++)
        if (!(d->status & TDES0_OWN))
            break;
    if (d->status & TDES0_OWN) {
        n_tx_err++;
        return -1;
    }

    tx_idx = (tx_idx + 1u) % TX_RING;
    n_tx++;
    return 0;
}

/* Frames arrive in ring order, so only rx_ring[rx_idx] is looked at.
 * FCS is NOT stripped (APCS only strips when the type/length field <= 1500,
 * i.e. never for IP/ARP), so the 4 CRC bytes are removed here. */
int eth_recv(void *frame, uint32_t maxlen)
{
    dma_desc_t *d = &rx_ring[rx_idx];
    uint32_t st = d->status;

    if (st & RDES0_OWN)
        return -1;

    uint32_t len = (st & RDES0_FL) >> 16;
    int ok = (st & RDES0_FS) && (st & RDES0_LS) && !(st & RDES0_ES) && len > FCS_LEN;
    int ret = -1;

    if (!ok) {
        n_rx_drop++;
    } else {
        len -= FCS_LEN;
        if (len > maxlen)
            len = maxlen;
        memcpy(frame, rx_buf[rx_idx], len);
        ret = (int)len;
        n_rx++;
    }

    d->ctrl = BUF_SIZE | RDES1_RCH;
    __asm volatile("dsb" ::: "memory");
    d->status = RDES0_OWN;
    __asm volatile("dsb" ::: "memory");

    DMA(DMA_STATUS)  = DMA_STATUS_RBUS;
    DMA(DMA_RX_POLL) = 1u;
    rx_idx = (rx_idx + 1u) % RX_RING;
    return ret;
}

void eth_stats(uint32_t *rx_ok, uint32_t *rx_drop, uint32_t *tx_ok, uint32_t *tx_err)
{
    if (rx_ok)   *rx_ok = n_rx;
    if (rx_drop) *rx_drop = n_rx_drop;
    if (tx_ok)   *tx_ok = n_tx;
    if (tx_err)  *tx_err = n_tx_err;
}

/* MMC counters (RM0410, MAC registers 0x0100..). The MAC counts all frames
 * it sees, including the ones its own address filter later throws away, so
 * rx_crc growing while rx_unicast stays flat means the wire is noisy. */
void eth_mmc_read(struct eth_mmc *m)
{
    m->rx_crc     = MAC(0x0194u);   /* MMCRFCECR */
    m->rx_align   = MAC(0x0198u);   /* MMCRFAECR */
    m->rx_unicast = MAC(0x01C4u);   /* MMCRGUFCR */
    m->tx_good    = MAC(0x0168u);   /* MMCTGFCR */
}

uint32_t eth_mac_debug(void)
{
    return MAC(0x0034u);            /* MACDBGR */
}

uint32_t eth_link_kicks(void)
{
    return n_kick;
}
