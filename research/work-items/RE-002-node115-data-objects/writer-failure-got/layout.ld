SECTIONS {
. = 0x10000; .meta : { *(.dynsym) }
.file 0x44a7ae : { *(.rodata.str1.1) }
.msg 0x456d73 : { *(.rodata..Lanon.*.25) }
.a 0x141e251 : { *(.text.*18handle_alloc_error) }
.b 0x141e264 : { *(.text.*12handle_error) }
.c 0x141e280 : { *(.text.*17capacity_overflow) }
.p 0x1680e80 : { _RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt = .; }
.e 0x5c827a0 : { _RNvCsfLfy6EI15iL_7___rustc26___rust_alloc_error_handler = .; }
.loc 0x63f3cf0 : { *(.data.rel.ro..Lanon.*.26) }
.got 0x64df6a0 : { *(.got) }
/DISCARD/ : { *(.text* .eh_frame .rodata* .data* .gcc_except_table*) }
}
