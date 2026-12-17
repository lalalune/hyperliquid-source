SECTIONS {
 .table 0x455d40 : { *variant.o(.rodata.cst16) }
 .evm_name 0x5eac0a : { *variant.o(.rodata..Lanon.*.12) }
 .broadcaster_name 0x5eac0d : { *variant.o(.rodata..Lanon.*.10) }
 .type_name 0x5ed201 : { *variant.o(.rodata..Lanon.*.11) }
 .address 0x2277b70 : { *(.text.address) }
 .body 0x22ec540 : { *(.text.variant) }
 .map 0x25e7670 : { *(.text.map) }
 .binary 0x25e8220 : { *(.text.binary) }
 .key 0x25e8750 : { *(.text.key) }
 .evm 0x298c640 : { *(.text.evm) }
 .accelerated 0x2a31790 : { *(.text.accelerated) }
 .detect 0x5cadd50 : { *(.text.unlikely.*cache21detect_and_initialize) }
 .xgetbv 0x5cae3e0 : { *(.text.*7__xgetbv) }
 .got 0x64dfa30 : { *(.got) }
 .cache 0x6500098 : { *(.bss.*cache5CACHE) }
}
INSERT BEFORE .text;
