"""Regression tests for native operand widths in tools/owner_tail_phases_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import owner_tail_phases_115 as m  # noqa: E402

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    assert cond, label


# 1. elem_ctor_ok: 32-bit %eax (elem_ctor.txt 0x60d58a1..0x60d58a8).
check(m.elem_ctor_ok(1 << 32), "0x60d58a1: (1<<32) has low 32-bit eax == 0")
check(m.elem_ctor_ok((1 << 32) + 0x10), "0x60d58a1: (1<<32)+0x10 has low 32-bit eax == 0x10")
check(m.elem_ctor_ok((1 << 32) + 0x6E), "0x60d58a8: (1<<32)+0x6e has low 32-bit eax == 0x6e")
check(not m.elem_ctor_ok((1 << 32) + 1), "0x60d58a1: (1<<32)+1 rejected")

# 2. element_array: 1-byte gate_byte (0x5f106d8 cmpb $0x0,0x31(%rbx)) and
#    unsigned 64-bit count (0x5f10776..0x5f1077d cmp/jb).
mem = m.Memory()
owner = mem.alloc(m.OWNER_SIZE)
seen = []
check(m.element_array(mem, owner, 5, 0x100, seen.append) == (0, 0, 0) and seen == [],
      "0x5f106d8: gate_byte=0x100 has low byte 0 -> null triple")
try:
    m.element_array(mem, owner, -1, 1, seen.append)
    raise AssertionError("count=-1 must wrap to u64 max and raise LengthError")
except m.LengthError:
    check(True, "0x5f1077a: negative count wraps to u64 max > ELEM_MAX_COUNT")
check(m.element_array(mem, owner, 1 << 64, 1, seen.append) == (0, 0, 0),
      "0x5f10776: count=1<<64 wraps to 0 -> null triple")

# 3. small_install_gate: field20 u32 (0x5f10933), field30 u8 (0x5f10bd0), fieldc58 u64 (0x5f10925).
check(not m.small_install_gate(1 << 32, 1, 1), "0x5f10933: field20=(1<<32) reads 0 as u32")
check(not m.small_install_gate(1, 0x100, 0), "0x5f10bd0: field30=0x100 reads 0 as u8")
check(not m.small_install_gate(1, 0, 1 << 64), "0x5f10925: fieldc58=(1<<64) reads 0 as u64")
check(m.small_install_gate(1, 0x101, 0), "0x5f10bd0: field30=0x101 has low byte 1")

# 4. descriptor_size: 32-bit unsigned arithmetic (small_install.txt 0x61c26fe..0x61c275a).
check(m.descriptor_size((1 << 32) + 512) == (8, 95),
      "0x61c26fe: value20 masks to u32 before ceil/256")
check(m.descriptor_size(-1) == (0, 31),
      "0x61c273b: 0xFFFFFFFF + 255 wraps mod 2**32 to 254 -> ceil 0 -> (0, 31)")
check(m.descriptor_size(-256) == (0x3FFFFFC, 0x1FFFFFFF),
      "0x61c273b: 0xFFFFFF00 + 255 == 0xFFFFFFFF -> ceil 0xFFFFFF")

print("%d checks passed" % CHECKS)
