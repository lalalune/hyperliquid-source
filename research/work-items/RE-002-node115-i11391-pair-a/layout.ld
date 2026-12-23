SECTIONS {
  . = 0x97f000;
  .rodata 0x980c00 : { *(.rodata.*) }
  .text 0x620dbe0 : { *(.text.*) }
  .imports 0x63f0a60 : { memcpy = .; _ZdlPvm = . + 0x320; _ZdlPv = . + 0xfc0; }
  .data.rel.ro 0x64d9dc8 : { *(.data.rel.ro.*) }
}
