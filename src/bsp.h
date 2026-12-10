#ifndef BSP_H
#define BSP_H

#include <stdint.h>

extern volatile uint32_t g_ms;

void crt0(void);
void clock_init(void);
void systick_init(void);
void mpu_init(void);
void cache_enable(void);

void led_init(void);
void led_toggle(void);

void uart_init(uint32_t baud);
void uart_putc(char c);
void uart_puts(const char *s);
void uart_printf(const char *fmt, ...);
int  uart_getc(void);

void hard_fault_report(void);

#endif
