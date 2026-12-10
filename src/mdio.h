#ifndef MDIO_H
#define MDIO_H

#include <stdint.h>

void mdio_init(void);
void mdio_write(unsigned phy, unsigned reg, uint16_t val);
uint16_t mdio_read(unsigned phy, unsigned reg);

#endif
