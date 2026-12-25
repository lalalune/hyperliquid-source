SECTIONS {
 .tf 0x60be8c : { *(.rodata.*2deyNt*) }
 .ts 0x935c24 : { *(.rodata.*u64_slow*) }
 .record 0x29356c0 : { KEEP(*(.text.*1SNt*)) }
 .fast 0x2cd7ac0 : { *(.text.*2deyNt*) }
 .address 0x2cd7d20 : { *(.text.*decode_u8_array*) }
 .slow 0x58225c0 : { *(.text.*u64_slow*) }
 .err 0x5822700 : { *(.text.*discriminant*) }
 .got 0x64e6c38 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
