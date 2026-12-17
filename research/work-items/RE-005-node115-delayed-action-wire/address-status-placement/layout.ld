SECTIONS {
 .evm_name 0x5eac0a : { *variant.o(.rodata..Lanon.*.9) }
 .broadcaster_name 0x5eac0d : { *variant.o(.rodata..Lanon.*.7) }
 .type_name 0x5ed201 : { *variant.o(.rodata..Lanon.*.8) }
 .error 0x5f3c3c : { *variant.o(.rodata..Lanon.*.2) }
 .address 0x2277b70 : { *(.text.address) }
 .body 0x22ec540 : { *(.text.variant) }
 .map 0x25e7670 : { *(.text.map) }
 .key 0x25e8750 : { *(.text.key) }
 .evm 0x298c640 : { *(.text.evm) }
 .formatter 0x2eabb50 : { *(.text.render) }
 .got 0x64e4cb8 : { *(.got) }
}
INSERT BEFORE .text;
