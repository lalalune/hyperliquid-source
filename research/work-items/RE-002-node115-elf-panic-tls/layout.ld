SECTIONS {
 .text 0x5c9f140 : {
 KEEP(*(.text.unlikely.*panic_count17is_zero_slow_path))
 KEEP(*(.text.*panic_count8increase))
 }
 . = 0x63f36c0;
 .tbss (NOLOAD) : {
 . += 512;
 KEEP(*(.tbss.*LOCAL_PANIC_COUNT*))
 . += 1104;
 }
 .got 0x64dfe90 : { *(.got) }
 .bss 0x6500090 (NOLOAD) : { *(.bss.*GLOBAL_PANIC_COUNT*) }
 /DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) }
}
