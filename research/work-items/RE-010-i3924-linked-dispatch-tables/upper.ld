SECTIONS {
 .exceptions 0x3e2c54 : { KEEP(*(.gcc_except_table.*venue_name_handler_[ab]*)) }
 .keys 0x915b34 : { KEEP(rec.o(.rodata.*select_keys*)) KEEP(timed.o(.rodata.*select_keys*)) }
 .names 0x9386b8 : { KEEP(*(.rodata.*venue_name_handler_[ab]*)) }
 .messages 0x93a17d : { KEEP(venue.o(.rodata..Lanon.*)) }
 .selectors 0x4e0fd10 : { KEEP(rec.o(.text.*select_keys*)) KEEP(timed.o(.text.*select_keys*)) }
 .handlers 0x59f6fa0 : { KEEP(*(.text.*venue_name_handler_[ab]*)) }
 .other 0x7000000 : { *(.text*) }
 /DISCARD/ : { *(.eh_frame*) }
}
