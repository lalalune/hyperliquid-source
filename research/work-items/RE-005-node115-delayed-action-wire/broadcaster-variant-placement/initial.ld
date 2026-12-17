SECTIONS {
 .evm_name 0x5eac0a : { *(.rodata..Lalloc_c7c882239f68858996c387002280404c) }
 .broadcaster_name 0x5eac0d : { *(.rodata..Lalloc_125d13f5c2b66bdbad3f6acd673db212) }
 .type_name 0x5ed201 : { *(.rodata..Lalloc_e586c157db65a89a65447732bfda5e04) }
 .address 0x2277b70 : { *(.text.address) }
 .body 0x22ec540 : { *(.text.variant) }
 .map 0x25e7670 : { *(.text.map) }
 .key 0x25e8750 : { *(.text.key) }
 .evm 0x298c640 : { *(.text.evm) }
}
INSERT BEFORE .text;
