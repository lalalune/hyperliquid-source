SECTIONS {
 .table 0x7c75c0 : { KEEP(*(.rodata.*6within17*)) }
 .eh_frame_hdr 0x900000 : { *(.eh_frame_hdr) }
 .eh_frame : { *(.eh_frame) }
 .text 0x4200d90 : { KEEP(*(.text.*6within17*)) }
 .got 0x64dfb50 : { *(.got) }
}
