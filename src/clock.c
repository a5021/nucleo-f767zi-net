#include "regs.h"
#include "bsp.h"

/* 180 MHz needs no over-drive on the F7 (VOS scale 1) */
#define CPU_HZ   180000000u
#define APB1_HZ   45000000u

void clock_init(void)
{
    RCC_APB1ENR |= (1u << 28); /* PWR clock */

    /* Voltage scale 1 (reset default, set explicitly) */
    PWR_CR1 = (PWR_CR1 & ~(3u << 14)) | (3u << 14);

    RCC_CR |= (1u << 0); /* HSI16ON */
    while (!(RCC_CR & (1u << 1))) {}

    /* 6 wait states at 180 MHz, ART prefetch + I/D cache */
    FLASH_ACR = (FLASH_ACR & ~0xFu) | 6u;
    FLASH_ACR |= (1u << 8) | (1u << 9) | (1u << 10);

    /* HSI 16 MHz: M=8 -> 2 MHz, N=180 -> 360 MHz VCO,
       P=/2 -> 180 MHz, Q=/15 -> 48 MHz */
    RCC_PLLCFGR = (8u << 0) | (180u << 6) | (0u << 16) | (15u << 24);
    (void)CPU_HZ;

    RCC_CR |= (1u << 24); /* PLLON */
    while (!(RCC_CR & (1u << 25))) {}

    /* AHB /1, APB1 /4 (45 MHz), APB2 /2 (90 MHz), SYSCLK = PLL */
    uint32_t cfgr = RCC_CFGR;
    cfgr &= ~((0xFu << 4) | (0x7u << 10) | (0x7u << 13) | 0x3u);
    cfgr |= (0u << 4) | (5u << 10) | (4u << 13) | 2u;
    RCC_CFGR = cfgr;
    while (((RCC_CFGR >> 2) & 0x3u) != 2u) {}
}

void systick_init(void)
{
    SYST_RVR = 180000u - 1u;
    SYST_CVR = 0;
    SYST_CSR = 7u;
}
