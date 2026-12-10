#ifndef REGS_H
#define REGS_H

#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(uintptr_t)(addr))
#define REG8(addr)  (*(volatile uint8_t *)(uintptr_t)(addr))

/* RCC */
#define RCC_BASE        0x40023800u
#define RCC_CR          REG32(RCC_BASE + 0x00)
#define RCC_PLLCFGR     REG32(RCC_BASE + 0x04)
#define RCC_CFGR        REG32(RCC_BASE + 0x08)
#define RCC_AHB1ENR     REG32(RCC_BASE + 0x30)
#define RCC_AHB2ENR     REG32(RCC_BASE + 0x34)
#define RCC_AHB3ENR     REG32(RCC_BASE + 0x38)
#define RCC_APB1ENR     REG32(RCC_BASE + 0x40)
#define RCC_APB2ENR     REG32(RCC_BASE + 0x44)

/* PWR */
#define PWR_BASE        0x40007000u
#define PWR_CR1         REG32(PWR_BASE + 0x00)
#define PWR_CSR1        REG32(PWR_BASE + 0x04)

/* FLASH interface */
#define FLASH_R_BASE    0x40023C00u
#define FLASH_ACR       REG32(FLASH_R_BASE + 0x00)

/* GPIO */
#define GPIOB_BASE      0x40020400u
#define GPIOD_BASE      0x40020C00u
#define GPIO_MODER(b)   REG32((b) + 0x00)
#define GPIO_OSPEEDR(b) REG32((b) + 0x08)
#define GPIO_PUPDR(b)   REG32((b) + 0x0C)
#define GPIO_IDR(b)     REG32((b) + 0x10)
#define GPIO_ODR(b)     REG32((b) + 0x14)
#define GPIO_BSRR(b)    REG32((b) + 0x18)
#define GPIO_AFRL(b)    REG32((b) + 0x20)
#define GPIO_AFRH(b)    REG32((b) + 0x24)

/* USART3 */
#define USART3_BASE     0x40004800u
#define USART3_CR1      REG32(USART3_BASE + 0x00)
#define USART3_CR2      REG32(USART3_BASE + 0x04)
#define USART3_CR3      REG32(USART3_BASE + 0x08)
#define USART3_BRR      REG32(USART3_BASE + 0x0C)
#define USART3_ISR      REG32(USART3_BASE + 0x1C)
#define USART3_ICR      REG32(USART3_BASE + 0x20)
#define USART3_RDR      REG32(USART3_BASE + 0x24)
#define USART3_TDR      REG32(USART3_BASE + 0x28)

/* Cortex-M7 */
#define SCB_VTOR        REG32(0xE000ED08u)
#define SCB_CCR         REG32(0xE000ED14u)
#define SCB_SHCSR       REG32(0xE000ED24u)
#define SCB_CPACR       REG32(0xE000ED88u)
#define SCB_CFSR        REG32(0xE000ED28u)
#define SCB_HFSR        REG32(0xE000ED2Cu)
#define SCB_MMFAR       REG32(0xE000ED34u)
#define SCB_BFAR        REG32(0xE000ED38u)
#define SCB_AIRCR       REG32(0xE000ED0Cu)

#define MPU_CTRL        REG32(0xE000ED94u)
#define MPU_RNR         REG32(0xE000ED98u)
#define MPU_RBAR        REG32(0xE000ED9Cu)
#define MPU_RASR        REG32(0xE000EDA0u)

#define SYST_CSR        REG32(0xE000E010u)
#define SYST_RVR        REG32(0xE000E014u)
#define SYST_CVR        REG32(0xE000E018u)

#define NVIC_ISER(n)    REG32(0xE000E100u + 4u * (n))

/* DBGMCU */
#define DBGMCU_IDCODE   REG32(0xE0042000u)
#define DBGMCU_CR       REG32(0xE0042004u)

#endif
