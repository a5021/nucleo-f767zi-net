#include <stdint.h>
#include "regs.h"
#include "bsp.h"
#include "util.h"

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss;

void crt0(void)
{
    uint32_t *src = &_sidata;
    for (uint32_t *dst = &_sdata; dst < &_edata;)
        *dst++ = *src++;
    for (uint32_t *dst = &_sbss; dst < &_ebss;)
        *dst++ = 0;

    SCB_VTOR = 0x08000000u;
    SCB_CPACR |= 0xFu << 20; /* CP10/CP11 full access */
    __asm volatile("dsb\n\tisb" ::: "memory");
}

volatile uint32_t g_ms;

void SysTick_Handler(void)
{
    g_ms++;
}

void Default_Handler(void)
{
    uint32_t *sp;
    __asm volatile("mrs %0, msp" : "=r"(sp));
    uart_puts("\r\n*** FAULT ***\r\n");
    uart_printf("CFSR=%08x HFSR=%08x\r\n",
                (unsigned)SCB_CFSR, (unsigned)SCB_HFSR);
    uart_printf("R0=%08x R1=%08x R2=%08x R3=%08x\r\n",
                (unsigned)sp[0], (unsigned)sp[1], (unsigned)sp[2], (unsigned)sp[3]);
    uart_printf("R12=%08x LR=%08x PC=%08x PSR=%08x\r\n",
                (unsigned)sp[4], (unsigned)sp[5], (unsigned)sp[6], (unsigned)sp[7]);
    for (;;)
        __asm volatile("wfi");
}

/* Replaced by the real handler in the Ethernet driver. */
void ETH_IRQHandler(void) __attribute__((weak, alias("Default_Handler")));

void hard_fault_report(void)
{
    uart_printf("\r\nFAULT: HFSR=%08x CFSR=%08x MMFAR=%08x BFAR=%08x\r\n",
                (unsigned)SCB_HFSR, (unsigned)SCB_CFSR,
                (unsigned)SCB_MMFAR, (unsigned)SCB_BFAR);
}
