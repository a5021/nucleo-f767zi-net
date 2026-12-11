/* VDD measurement through the internal VREFINT reference (STM32F7).
 *
 * VREFINT is factory-calibrated at 3.3 V; the calibration word lives in
 * system memory. Measuring VREFINT against VDD and comparing with that
 * word gives the actual rail voltage: VDD = 3.3 V * CAL / raw.
 */
#include <stdint.h>
#include "adc.h"
#include "regs.h"
#include "bsp.h"

#define ADC1_BASE   0x40012000u
#define ADC_CCR     REG32(0x40012304u)          /* common control */

#define ADC_SR      REG32(ADC1_BASE + 0x00u)
#define ADC_CR1     REG32(ADC1_BASE + 0x04u)
#define ADC_CR2     REG32(ADC1_BASE + 0x08u)
#define ADC_SMPR1   REG32(ADC1_BASE + 0x0Cu)
#define ADC_SQR1    REG32(ADC1_BASE + 0x2Cu)
#define ADC_SQR3    REG32(ADC1_BASE + 0x34u)
#define ADC_DR      REG32(ADC1_BASE + 0x4Cu)

#define VREFINT_CAL (*(const uint16_t *)(uintptr_t)0x1FF0F44Au)

int vdd_mv(uint32_t *mv, uint32_t *raw_out)
{
    RCC_APB2ENR |= 1u << 8;                     /* ADC1 clock */
    (void)RCC_APB2ENR;

    ADC_CCR = (ADC_CCR & ~(3u << 16)) | (1u << 16); /* ADCPRE = /4 */
    ADC_CCR |= 1u << 23;                            /* TSVREFE: VREFINT on */

    /* ADON lives in CR2 bit 0 on the F7 (in CR1 on the F1). Leaving it 0
       keeps the ADC off, so SWSTART never produces an EOC. */
    ADC_CR2 = 1u | (14u << 24) | (1u << 28);        /* ADON, SWSTART trig */
    ADC_CR1 = 0;                                    /* 12 bit resolution */
    ADC_SMPR1 = (ADC_SMPR1 & ~(7u << 21)) | (7u << 21); /* ch17, 480 cyc */
    ADC_SQR1 = 0;                                   /* one conversion */
    ADC_SQR3 = 17u;                                 /* VREFINT */

    uint32_t t = g_ms;
    while (g_ms - t < 3u)                           /* tSTAB */
        ;

    /* The first conversion after power-up returns garbage; take three and
       keep the last. */
    uint32_t raw = 0;
    for (int k = 0; k < 3; k++) {
        ADC_CR2 |= 1u << 30;                        /* SWSTART */
        t = g_ms;
        while (!(ADC_SR & 2u)) {                    /* EOC */
            if (g_ms - t > 50u)
                return -1;
        }
        raw = ADC_DR & 0xFFFu;                      /* reading DR clears EOC */
    }
    if (raw == 0)
        return -1;

    *mv = (3300u * (uint32_t)VREFINT_CAL) / raw;
    if (raw_out)
        *raw_out = raw;
    return 0;
}
