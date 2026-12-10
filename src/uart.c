#include "regs.h"
#include "bsp.h"
#include "util.h"

#define RX_RING 256

static volatile uint8_t rx_ring[RX_RING];
static volatile uint16_t rx_head, rx_tail;

void uart_init(uint32_t baud)
{
    RCC_AHB1ENR |= (1u << 3);  /* GPIOD */
    RCC_APB1ENR |= (1u << 18); /* USART3 */
    (void)RCC_AHB1ENR;
    (void)RCC_APB1ENR;

    /* PD8/PD9 alternate function 7 (USART3) */
    GPIO_MODER(GPIOD_BASE) = (GPIO_MODER(GPIOD_BASE) & ~((3u << 16) | (3u << 18)))
                             | (2u << 16) | (2u << 18);
    GPIO_OSPEEDR(GPIOD_BASE) |= (2u << 16) | (2u << 18);
    GPIO_PUPDR(GPIOD_BASE) = (GPIO_PUPDR(GPIOD_BASE) & ~((3u << 16) | (3u << 18)))
                             | (1u << 18); /* PD9 = RX, pull-up */
    GPIO_AFRH(GPIOD_BASE) = (GPIO_AFRH(GPIOD_BASE) & ~((0xFu << 0) | (0xFu << 4)))
                            | (7u << 0) | (7u << 4);

    const uint32_t apb1 = 45000000u;
    USART3_BRR = (apb1 + baud / 2u) / baud;

    USART3_CR1 = (1u << 0)  /* UE */
               | (1u << 2)  /* RE */
               | (1u << 3)  /* TE */
               | (1u << 5); /* RXNEIE */

    NVIC_ISER(1) |= 1u << (39 - 32); /* USART3 = IRQ 39 */
}

void USART3_IRQHandler(void)
{
    uint32_t isr = USART3_ISR;
    if (isr & (1u << 3)) /* ORE */
        USART3_ICR = (1u << 3);
    while (USART3_ISR & (1u << 5)) { /* RXNE */
        uint8_t c = (uint8_t)USART3_RDR;
        uint16_t next = (uint16_t)((rx_head + 1u) % RX_RING);
        if (next != rx_tail) {
            rx_ring[rx_head] = c;
            rx_head = next;
        }
    }
}

int uart_getc(void)
{
    if (rx_tail == rx_head)
        return -1;
    int c = rx_ring[rx_tail];
    rx_tail = (uint16_t)((rx_tail + 1u) % RX_RING);
    return c;
}

void uart_putc(char c)
{
    while (!(USART3_ISR & (1u << 7))) {}
    USART3_TDR = (uint8_t)c;
}

void uart_puts(const char *s)
{
    while (*s)
        uart_putc(*s++);
}

void uart_printf(const char *fmt, ...)
{
    char buf[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    uart_puts(buf);
}
