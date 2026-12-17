SECTIONS {
 .text 0x45541a0 : { *(.text.*nested_position*) . = 0x6290; *(.text.*outer_position*) }
 .got 0x64dfb50 : { *(.got) }
}
