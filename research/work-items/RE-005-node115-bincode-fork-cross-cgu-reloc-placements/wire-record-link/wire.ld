SECTIONS {
 .tf 0x60be8c : { *(.rodata.*2deyNt*) }
 .ts 0x935c24 : { *(.rodata.*u64_slow*) }
 .plain 0x29357b0 : { KEEP(*(.text.addr_sig)) }
 .timed 0x2935960 : { KEEP(*(.text.addr_u64_sig)) }
 .fields 0x2cd7830 : { *(.text.*9Signature*) }
 .fast 0x2cd7ac0 : { *(.text.*2deyNt*) }
 .address 0x2cd7d20 : { *(.text.*decode_u8_array*) }
 .words 0x2cd7d90 : { *(.text.*5limbs*) }
 .slow 0x58225c0 : { *(.text.*u64_slow*) }
 .err 0x5822700 : { *(.text.*discriminant*) }
 .unwrap 0x644f218 : { *(.data.rel.ro..Lanon.*.2) }
 .refund 0x644f3a0 : { *(.data.rel.ro..Lanon.*.1) }
 .got 0x64e6c38 : { *(.got) }
 /DISCARD/ : { *(.eh_frame*) }
}
