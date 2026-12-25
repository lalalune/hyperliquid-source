SECTIONS {
 .tlm 0x60be7c : { *(.rodata.*2demNt*) }
 .tlj 0x60be9c : { *(.rodata.*lower_index*) }
 .tj 0x935bec : { *(.rodata.*2dejNt*) }
 .tsm 0x935c14 : { *(.rodata.*u32_slow*) }
 .tsj 0x935c34 : { *(.rodata.*usize_slow*) }
 .flm 0x2cd79c0 : { KEEP(*(.text.*2demNt*)) }
 .flj 0x2cd7bb0 : { KEEP(*(.text.*lower_index*)) }
 .fj 0x5821340 : { KEEP(*(.text.*2dejNt*)) }
 .sm 0x5822490 : { *(.text.*u32_slow*) }
 .err 0x5822700 : { *(.text.*discriminant*) *(.text.*reject*) }
 .sj 0x5822710 : { *(.text.*usize_slow*) }
 .got 0x64e7f70 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
