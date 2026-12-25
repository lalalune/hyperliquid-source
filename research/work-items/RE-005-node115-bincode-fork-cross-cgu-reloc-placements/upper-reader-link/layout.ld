SECTIONS {
 .tm 0x935bcc : { *(.rodata.*2demNt*) }
 .tj 0x935bec : { *(.rodata.*2dejNt*) }
 .tsm 0x935c14 : { *(.rodata.*u32_slow*) }
 .tsj 0x935c34 : { *(.rodata.*usize_slow*) }
 .fm 0x5821150 : { KEEP(*(.text.*2demNt*)) }
 .fj 0x5821340 : { KEEP(*(.text.*2dejNt*)) }
 .sm 0x5822490 : { *(.text.*u32_slow*) }
 .err 0x5822700 : { *(.text.*discriminant*) }
 .sj 0x5822710 : { *(.text.*usize_slow*) }
 .got 0x64e7f70 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
