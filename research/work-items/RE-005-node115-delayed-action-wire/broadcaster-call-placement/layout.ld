SECTIONS {
 .literal 0x5f6ec5 : { *(.rodata..Lanon.*) }
 .variant 0x22ec540 : { *(.text._ZN6bridge7variant*) }
 .key 0x25e8750 : { *(.text._ZN6bridge3key*) }
 .body 0x282f570 : { *(.text.broadcaster) }
}
INSERT BEFORE .text;
