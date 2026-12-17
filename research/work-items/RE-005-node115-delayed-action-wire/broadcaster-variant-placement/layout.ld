SECTIONS {
 .evm_name 0x5eac0a : { *(.rodata..Lanon.*.8) }
 .broadcaster_name 0x5eac0d : { *(.rodata..Lanon.*.7) }
 .type_name 0x5ed201 : { *(.rodata..Lanon.*.2) }
 .address 0x2277b70 : { *(.text.address) }
 .body 0x22ec540 : { *(.text.variant) }
 .map 0x25e7670 : { *(.text.map) }
 .key 0x25e8750 : { *(.text.key) }
 .evm 0x298c640 : { *(.text.evm) }
}
INSERT BEFORE .text;
