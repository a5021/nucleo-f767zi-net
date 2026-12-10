/* Bit-banged MDIO for the LAN8742A on NUCLEO-F767ZI:
 * MDC = PC1, MDIO = PA2.  MDC <= 2.5 MHz, so a few NOPs is enough. */

#include "regs.h"
#include "mdio.h"

#define GPIOA_BASE 0x40020000u
#define GPIOA 0x40020000u
#define GPIOC 0x40020800u

static void mdio_delay(void)
{
    for (volatile int i = 0; i < 12; i++)
        __asm volatile("nop");
}

static void mdc(int level)
{
    if (level)
        GPIO_BSRR(GPIOC) = 1u << 1;
    else
        GPIO_BSRR(GPIOC) = 1u << (1 + 16);
}

static void mdio_out(int level)
{
    if (level)
        GPIO_BSRR(GPIOA) = 1u << 2;
    else
        GPIO_BSRR(GPIOA) = 1u << (2 + 16);
}

static int mdio_in(void)
{
    return (GPIO_IDR(GPIOA) >> 2) & 1u;
}

static void mdio_drive(int on)
{
    if (on)
        GPIO_MODER(GPIOA) = (GPIO_MODER(GPIOA) & ~(3u << 4)) | (1u << 4);
    else
        GPIO_MODER(GPIOA) = (GPIO_MODER(GPIOA) & ~(3u << 4)) | (0u << 4);
}

static void bit(int v)
{
    mdio_out(v);
    mdio_delay();
    mdc(1);
    mdio_delay();
    mdc(0);
}

void mdio_init(void)
{
    RCC_AHB1ENR |= (1u << 0) | (1u << 2); /* GPIOA, GPIOC */
    (void)RCC_AHB1ENR;

    /* PC1: output push-pull */
    GPIO_MODER(GPIOC) = (GPIO_MODER(GPIOC) & ~(3u << 2)) | (1u << 2);
    GPIO_OSPEEDR(GPIOC) |= (2u << 2);

    /* PA2: push-pull output, pull-up */
    GPIO_MODER(GPIOA) = (GPIO_MODER(GPIOA) & ~(3u << 4)) | (1u << 4);
    GPIO_PUPDR(GPIOA) = (GPIO_PUPDR(GPIOA) & ~(3u << 4)) | (1u << 4);
    GPIO_OSPEEDR(GPIOA) |= (2u << 4);

    mdc(0);
    mdio_out(1);
}

static void preamble(void)
{
    for (int i = 0; i < 32; i++)
        bit(1);
}

void mdio_write(unsigned phy, unsigned reg, uint16_t val)
{
    mdio_drive(1);
    mdio_out(1);
    preamble();
    bit(0);
    bit(1); /* start of frame */
    bit(0);
    bit(1); /* opcode 01 = write (10 is read) */
    for (int i = 4; i >= 0; i--)
        bit((int)((phy >> i) & 1u));
    for (int i = 4; i >= 0; i--)
        bit((int)((reg >> i) & 1u));
    bit(1);
    bit(0); /* turnaround */
    for (int i = 15; i >= 0; i--)
        bit((val >> i) & 1u);
    /* leave the line driven high: it is a push-pull output, and the next
       frame must not start with the pad still in input mode */
    mdio_out(1);
    mdio_drive(1);
    for (int i = 0; i < 20; i++) /* inter-frame gap, PHY needs it */
        mdio_delay();
}

uint16_t mdio_read(unsigned phy, unsigned reg)
{
    mdio_drive(1); /* make sure the pad is an output before the preamble */
    mdio_out(1);
    preamble();
    bit(0);
    bit(1); /* start of frame */
    bit(1);
    bit(0); /* opcode 10 = read */
    for (int i = 4; i >= 0; i--)
        bit((int)((phy >> i) & 1u));
    for (int i = 4; i >= 0; i--)
        bit((int)((reg >> i) & 1u));

    mdio_drive(0); /* release the line, PHY drives turnaround + data */
    mdio_delay();
    mdc(1);
    mdio_delay();
    mdc(0);
    mdio_delay();
    mdc(1);
    mdio_delay();
    mdc(0);

    uint16_t v = 0;
    for (int i = 0; i < 16; i++) {
        mdio_delay();
        v = (uint16_t)((v << 1) | (uint16_t)mdio_in());
        mdc(1);
        mdio_delay();
        mdc(0);
    }
    mdio_drive(1);
    mdio_out(1);
    mdio_delay();
    return v;
}
