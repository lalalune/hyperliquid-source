_ZdlPvm = 0x63f0d80;
_ZN7rocksdb9CleanableD2Ev = 0x61bd0e0;
SECTIONS {
.heap 0x5d49530 : { *(.text._ZSt*__adjust_heap*) }
.ins 0x5d497e0 : { *(.text._ZSt*__insertion_sort*) }
.intro 0x5d4a3f0 : { *(.text._ZSt*__introsort_loop*) }
.destroy 0x5d50470 : { *(.text._Z7destroy*) }
/DISCARD/ : { *(*) }
}
