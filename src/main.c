#include "bsp.h"
#include "console.h"
#include "eth.h"
#include "net.h"

static const uint8_t board_mac[6] = { 0x02, 0x80, 0xE1, 0xF7, 0x67, 0x01 };

int main(void)
{
    clock_init();
    systick_init();
    led_init();
    uart_init(115200);

    uart_puts("\r\nSTM32F767ZI bare-metal console, 180 MHz\r\n"
              "Type 'help' for commands.\r\n");

    int erc = eth_init(board_mac);
    if (erc)
        uart_printf("eth_init failed: %d (-1 no PHY, -2 PHY reset, -3 MAC reset / no REF_CLK)\r\n", erc);
    net_init();

    console_init();

    uint32_t tick = 0;
    for (;;) {
        console_poll();
        eth_link_task();
        net_poll();
        uint32_t now = g_ms;
        if (now - tick >= 500u) {
            tick = now;
            led_toggle();
        }
    }
}
