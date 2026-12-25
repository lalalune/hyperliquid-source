SECTIONS {
 .tf 0x60be8c : { *(.rodata.*2deyNt*) }
 .ts 0x935c24 : { *(.rodata.*u64_slow*) }
 .fast 0x2cd7ac0 : { KEEP(*(.text.*2deyNt*)) }
 .slow 0x58225c0 : { KEEP(*(.text.*u64_slow*)) }
 .err 0x5822700 : { *(.text.*discriminant*) }
 .got 0x64e6c38 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
