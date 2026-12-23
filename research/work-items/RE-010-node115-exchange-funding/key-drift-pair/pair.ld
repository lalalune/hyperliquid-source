SECTIONS
{
  .collector_lsda 0x2098e8 : { *exch.exch.*(.gcc_except_table.*) }
  .sort_lsda 0x384fb8 : { *exch.base-*(.gcc_except_table.*) }
  .eh_frame 0x103d604 : SUBALIGN(4) { KEEP(*(.eh_frame)) }
  .collector 0x22c06b0 : { *exch.exch.*(.text.*) }
  .sort 0x4f3a3e0 : { *exch.base-*(.text.*) }
  .got 0x64df480 : { *(.got) }
  .personality 0x64efa28 : { *(.data.DW.ref.rust_eh_personality) }
}
