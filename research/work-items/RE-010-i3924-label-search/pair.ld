SECTIONS {
  .path 0x43a956 : { *(.rodata.str1.1) }
  .find 0x37c1a00 : { KEEP(*(.text.find_name)) }
  .next 0x37c4200 : { KEEP(*(.text.*btree*4next*)) }
  .end 0x646aa60 : { *(.data.rel.ro..Lanon.*.1) }
  .start 0x646ebd8 : { *(.data.rel.ro..Lanon.*.3) }
  .got 0x64df9f0 : { *(.got) }
  /DISCARD/ : { *(.eh_frame*) }
}
