ENTRY(Reset_Handler)

MEMORY
{
  FLASH  (rx)  : ORIGIN = 0x08000000, LENGTH = 2048K
  DTCM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
  SRAM1  (rwx) : ORIGIN = 0x20020000, LENGTH = 368K
  SRAM2  (rwx) : ORIGIN = 0x2007C000, LENGTH = 16K
}

_estack = ORIGIN(DTCM) + LENGTH(DTCM);

SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH

  .text : {
    *(.text .text.*)
    *(.rodata .rodata.*)
    *(.glue_7 .glue_7t)
    . = ALIGN(4);
  } > FLASH

  .ARM.exidx : { *(.ARM.exidx*) } > FLASH

  _sidata = LOADADDR(.data);

  .data : {
    . = ALIGN(4);
    _sdata = .;
    *(.data .data.*)
    . = ALIGN(4);
    _edata = .;
  } > DTCM AT > FLASH

  .bss (NOLOAD) : {
    . = ALIGN(4);
    _sbss = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(4);
    _ebss = .;
  } > DTCM

  /* DMA-visible, non-cacheable area: Ethernet descriptors and buffers */
  .eth_nocache (NOLOAD) : {
    . = ALIGN(32);
    _seth = .;
    KEEP(*(.eth_nocache .eth_nocache.*))
    . = ALIGN(32);
    _eeth = .;
  } > SRAM1

  /DISCARD/ : { *(.ARM.attributes) }
}
