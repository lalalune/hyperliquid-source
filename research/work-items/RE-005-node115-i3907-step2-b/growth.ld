SECTIONS {
    .fail 0x141e264 (NOLOAD) : { @error@ = .; }
    .alloc 0x231dc90 (NOLOAD) : { @finish@ = .; }
    .reserve 0x231e050 : { KEEP(*(.text.*do_reserve_and_handle*)) }
    .got 0x64df498 : { *(.got) }
}
