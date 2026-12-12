#ifndef ETH_H
#define ETH_H

#include <stdint.h>

/* 0 = ok, -1 = PHY does not answer on MDIO, -2 = PHY reset did not finish,
 * -3 = MAC DMA soft reset timed out (usually: no 50 MHz REF_CLK on PA1) */
int  eth_init(const uint8_t mac[6]);
int  eth_link_up(void);
void eth_link_task(void);
/* 1 when the MAC transmitter is enabled (eth_send will not drop the frame). */
int  eth_tx_ready(void);
extern int eth_link_auto;
extern int eth_flapfix;
void eth_get_mac(uint8_t out[6]);
int  eth_send(const void *frame, uint32_t len);
int  eth_recv(void *frame, uint32_t maxlen);
void eth_stats(uint32_t *rx_ok, uint32_t *rx_drop, uint32_t *tx_ok, uint32_t *tx_err);

/* MAC management counters, read straight from the MAC (no PHY involved). */
struct eth_mmc {
    uint32_t rx_crc;        /* frames received with a CRC error */
    uint32_t rx_align;      /* frames received with an alignment error */
    uint32_t rx_unicast;    /* good unicast frames received */
    uint32_t tx_good;       /* good frames transmitted */
};
void eth_mmc_read(struct eth_mmc *m);
uint32_t eth_mac_debug(void);
uint32_t eth_link_kicks(void);

#endif
