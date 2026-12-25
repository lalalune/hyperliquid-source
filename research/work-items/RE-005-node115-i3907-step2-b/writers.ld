SECTIONS {
    .switch 0x60be64 : { *(.rodata.*5Enum6*) }
    .grow 0x231e050 (NOLOAD) : { @reserve@ = .; }
    .list 0x232d9e0 (NOLOAD) : { @list@ = .; }
    .maps 0x2702610 (NOLOAD) : { @maps@ = .; }
    .array 0x2788120 : { *(.text.*Ahj20_*) }
    .tag 0x2935c50 : { *(.text.*18varint_u32_ordered*) }
    .scalar 0x2935e30 : { *(.text.*18varint_u64_ordered*) }
    .fixed 0x2a01300 : { *(.text.*11ThreeChunks*) }
    .outer 0x2cd6de0 : { KEEP(*(.text.*5Enum6*)) }
    .got 0x64df508 : { *(.got) }
}
