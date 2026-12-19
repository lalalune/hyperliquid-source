SECTIONS {
 .path 0x44e31f : { GATEOBJ(.rodata.str1.1) }
 .initrow 0x3d1e770 : { KEEP(*(.text.*7default17*)) }
 .lookup 0x4ef4480 : { KEEP(*(.text.*indexmap*3get17*)) }
 .pair 0x52562e0 : { KEEP(*(.text.REC)) KEEP(*(.text.TIMED)) }
 .borrow 0x5613900 : { KEEP(*(.text.*call_once_force*)) }
 .consume 0x561fc40 : { *(.text.*vtable.shim*) }
 .text 0x5700000 : { *(.text*) }
 .table 0x64aa698 : { GATEOBJ(.data.rel.ro..Lanon.*.0) GATEOBJ(.data.rel.ro..Lanon.*.2) }
 .panic 0x64aa750 : { GATEOBJ(.data.rel.ro..Lanon.*.3) }
 .got 0x64e71a8 : { *(.got) }
 .row 0x64fd9b0 : { *(.data.*DEFAULT*) }
 /DISCARD/ : { *(.eh_frame*) }
}
