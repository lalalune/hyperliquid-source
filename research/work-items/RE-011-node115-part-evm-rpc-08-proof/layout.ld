SECTIONS {
 .table 0x47e33c : { *(.rodata.*6decode*) }
 .helper 0x1704de0 : { *(.text.unlikely.*12invalid_type*) }
 .code 0x1705900 : { *(.text.*6decode*) }
 .visitor 0x640bec0 : { *(.data.rel.ro.*.1) }
 .got 0x64e08e0 : { *(.got) }
 .rest 0x6500000 : { *(.text*) *(.rodata*) }
 .data 0x6510000 : { *(.data*) }
 /DISCARD/ : { *(.eh_frame) }
}
