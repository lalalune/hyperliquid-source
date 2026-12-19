SECTIONS {
 .writer 0x4ecead0 : { KEEP(*(.text.WRITER)) }
 .lookup 0x4ef4480 : { KEEP(*(.text.LOOKUP)) KEEP(*(.text.KEYHASH)) }
 .search 0x4eff000 : { KEEP(*(.text.SEARCH)) }
 .text 0x5700000 : { *(.text*) }
 .getloc 0x649e918 : { GETLOC }
 .coreloc 0x649e948 : { CORELOC }
 .rawloc 0x649eb08 : { FIRSTLOC SECONDLOC THIRDLOC }
 .got 0x64df520 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
