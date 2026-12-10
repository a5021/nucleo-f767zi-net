#include "regs.h"
#include "bsp.h"

void mpu_init(void)
{
    /* Region 0: SRAM1 first 64 KB (ETH descriptors + buffers),
       non-cacheable, non-shareable, full access */
    MPU_CTRL = 0;
    __asm volatile("dsb\n\tisb" ::: "memory");
    MPU_RNR = 0;
    MPU_RBAR = 0x20020000u;
    MPU_RASR = (15u << 1) /* 2^(15+1) = 64 KB */
               | (1u << 19) /* TEX = 001: Normal */
               | (0u << 18) | (0u << 17) | (0u << 16) /* S=0, C=0, B=0 */
               | (3u << 24) /* full access */
               | 1u;
    MPU_CTRL = 1u | (1u << 2); /* enable + default map */
    __asm volatile("dsb\n\tisb" ::: "memory");
}

void cache_enable(void)
{
    SCB_CCR |= (1u << 17) | (1u << 16); /* IC, DC */
    __asm volatile("dsb\n\tisb" ::: "memory");
}

void led_init(void)
{
    RCC_AHB1ENR |= (1u << 1); /* GPIOB */
    (void)RCC_AHB1ENR;
    GPIO_MODER(GPIOB_BASE) = (GPIO_MODER(GPIOB_BASE) & ~(3u << 14)) | (1u << 14);
    GPIO_OSPEEDR(GPIOB_BASE) |= (2u << 14);
}

void led_toggle(void)
{
    if (GPIO_ODR(GPIOB_BASE) & (1u << 7))
        GPIO_BSRR(GPIOB_BASE) = 1u << (7 + 16);
    else
        GPIO_BSRR(GPIOB_BASE) = 1u << 7;
}
