SECTIONS {
 .id 0x4503e0 : { *(.rodata.cst16) }
 .typeid 0x5ca55f0 : { *(.text.*type_id*) }
 .take 0x5ca6200 : { *(.text.take_box) }
 .any 0x64c3e20 : { *(.data.rel.ro.*) }
 .got 0x64df480 : { *(.got) }
 allocate = ADDR(.take) + (0x6355830 - 0x5ca6200);
 failed = ADDR(.take) - (0x5ca6200 - 0x141e251);
}
