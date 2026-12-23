SECTIONS {
 .vectors 0x450000 : { *(.rodata.cst16) }
 .tables 0x7c7548 : { KEEP(*(.rodata.*7address17*)) KEEP(*(.rodata.*6within17*)) }
 .lows 0x7c8803 : { *(.rodata..Lanon.*) }
 .eh_frame_hdr 0x900000 : { *(.eh_frame_hdr) }
 .eh_frame : { *(.eh_frame) }
 .text 0x4200710 : { KEEP(*(.text.*18is_special_address17*)) KEEP(*(.text.*23is_fixed_system_address17*)) KEEP(*(.text.*7address17*)) KEEP(*(.text.*6within17*)) }
 .got 0x64e7140 : { *(.got) }
}
VERSION { { local: *; }; }
