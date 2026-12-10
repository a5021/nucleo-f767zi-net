    .syntax unified
    .cpu cortex-m7
    .thumb

    .section .isr_vector, "a", %progbits
    .global g_pfnVectors
    .type g_pfnVectors, %object
g_pfnVectors:
    /* Cortex-M7 system exceptions */
    .word _estack
    .word Reset_Handler
    .word Default_Handler          /* NMI */
    .word Default_Handler          /* HardFault */
    .word Default_Handler          /* MemManage */
    .word Default_Handler          /* BusFault */
    .word Default_Handler          /* UsageFault */
    .word 0
    .word 0
    .word 0
    .word 0
    .word Default_Handler          /* SVCall */
    .word Default_Handler          /* DebugMon */
    .word 0
    .word Default_Handler          /* PendSV */
    .word SysTick_Handler

    /* IRQ 0..38: unused */
    .rept 39
    .word Default_Handler
    .endr

    .word USART3_IRQHandler        /* IRQ 39 */

    /* IRQ 40..60: unused */
    .rept 21
    .word Default_Handler
    .endr

    .word ETH_IRQHandler           /* IRQ 61: ETH */

    /* IRQ 62..109: unused */
    .rept 48
    .word Default_Handler
    .endr

    .size g_pfnVectors, . - g_pfnVectors

    .text
    .thumb_func
    .global Reset_Handler
    .type Reset_Handler, %function
Reset_Handler:
    bl      crt0
    bl      main
1:  b       1b
    .size Reset_Handler, . - Reset_Handler
