#ifndef ADC_H
#define ADC_H

#include <stdint.h>

/* Measure the 3.3 V rail using the internal VREFINT reference and its
 * factory calibration word. 0 = ok, -1 = conversion failed. */
int vdd_mv(uint32_t *mv, uint32_t *raw);

#endif
