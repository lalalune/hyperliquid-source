SECTIONS {
  .path 0x43a956 : { *(.rodata.str1.1) }
  .spot 0x45a090 : { *(.rodata.cst4) }
  .find 0x37c1a00 : { KEEP(*(.text.find_name)) }
  .next 0x37c4200 : { KEEP(*(.text.*btree*4next*)) }
  .contains 0x43cd5b0 : { *(.text.*8contains) }
  .collision 0x446a8e0 : { KEEP(*(.text.collision)) }
  .dispose 0x44e0810 : { *(.text.*7dispose) }
  .end 0x646aa60 : { *(.data.rel.ro..Lanon.*.3) }
  .start 0x646ebd8 : { *(.data.rel.ro..Lanon.*.2) }
  .got 0x64df9d8 : { *(.got) }
  /DISCARD/ : { *(.eh_frame*) }
}
