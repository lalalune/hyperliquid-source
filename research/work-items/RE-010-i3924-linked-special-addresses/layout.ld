SECTIONS {
 .vectors 0x450000 : { *(.rodata.cst16) }
 .tables TABLES : { KEEP(*(.rodata.*7address17*)) KEEP(*(.rodata.*6within17*)) }
 .lows LOWS : { *(.rodata..Lanon.*) }
 .eh_frame_hdr 0x900000 : { *(.eh_frame_hdr) }
 .eh_frame : { *(.eh_frame) }
 .text CODE : { KEEP(*(.text.*18is_special_address17*)) KEEP(*(.text.*23is_fixed_system_address17*)) KEEP(*(.text.*7address17*)) KEEP(*(.text.*6within17*)) }
 .got SLOTS : { *(.got) }
}
