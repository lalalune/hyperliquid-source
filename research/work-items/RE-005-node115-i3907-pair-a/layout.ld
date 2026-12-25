ENTRY(count_rows)
SECTIONS
{
  .rodata 0x439c31 : { *(.rodata.str1.1) }
  .external 0x1681da0 (NOLOAD) : { _RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow = .; }
  .deque 0x24e8860 : { *(.text.count_rows) }
  .words 0x2788050 : { *(.text.*5LimbsyENt*6Encode6encode*) }
  .scalar 0x29360e0 : { *(.text.*18varint_u64_ordered*) }
  .deque_loc 0x643b688 : { *(.data.rel.ro.anon.*) }
  .scalar_loc 0x6440bd8 : { *(.data.rel.ro..Lanon.*) }
  .got 0x64df520 : { *(.got) }
}
