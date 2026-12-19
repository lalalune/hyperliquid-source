SECTIONS {
 .exceptions 0x22a400 : { KEEP(*(.gcc_except_table.*venue_name_handler_c*)) }
 .names 0x5f270c : { KEEP(*(.rodata.*venue_name_handler_c*)) }
 .messages 0x5f3d49 : { KEEP(venue.o(.rodata..Lanon.*)) }
 .handlers 0x2668210 : { KEEP(*(.text.*venue_name_handler_c*)) }
 .other 0x7000000 : { *(.text*) }
 /DISCARD/ : { *(.eh_frame*) }
}
