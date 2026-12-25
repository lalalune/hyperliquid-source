SECTIONS {
  .spot 0x45a090 : { *(.rodata.cst4) }
  .find 0x37c1a00 : { KEEP(*(.text.find_name)) }
  .next 0x37c4200 : { KEEP(*(.text.*btree*4next*)) }
  .contains 0x43cd5b0 : { *(.text.*8contains) }
  .collision 0x446a8e0 : { KEEP(*(.text.collision)) }
  .lookup 0x446af70 : { *(.text.lookup) }
  .dispose 0x44e0810 : { *(.text.*7dispose) }
  .got 0x64e6a50 : { *(.got) }
  /DISCARD/ : { *(.eh_frame*) }
}
