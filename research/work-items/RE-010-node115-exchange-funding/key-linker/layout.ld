SECTIONS
{
  .gcc_except_table 0x2098e8 : { *(.gcc_except_table.*) }
  .eh_frame 0x10ebc28 : { KEEP(*(.eh_frame)) }
  .text 0x22c06b0 : { *(.text.*) }
  .got 0x64df480 : { *(.got) }
  .personality 0x64efa28 : { *(.data.DW.ref.rust_eh_personality) }
}
