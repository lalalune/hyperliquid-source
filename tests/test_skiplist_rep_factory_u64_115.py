#!/usr/bin/env python3
"""Unsigned 64-bit register-width tests for tools/skiplist_rep_factory_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import skiplist_rep_factory_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def main():
    # huge_align (0x605cfa0): cmp + ja (0x605cfb0) / jae (0x605cfc1) on u64 %rdi
    check(m.huge_align(-1) == 0x80000000, "huge_align(-1) wraps to u64 max -> 0x80000000")
    check(m.huge_align(-0x100) == 0x80000000, "huge_align(-0x100) wraps above 2GiB -> 0x80000000")
    check(m.huge_align((1 << 64) + 0x2001) == 0x2010, "huge_align wraps mod 2^64 before compare")
    check(m.huge_align(1 << 64) == 0x1000, "huge_align(2^64) wraps to 0 -> 0x1000")

    # arena_block_size (0x605e03e..0x605e051): shr $3 + cmp $0x100000 + cmovae
    check(m.arena_block_size(-8) == 0x20000, "arena_block_size(-8) wraps to u64 >= 0x100000 -> 0x20000")
    check(m.arena_block_size((1 << 64) + 0x8000) == 0x1000, "arena_block_size wraps mod 2^64 before shr/cap")

    # arena_subinit (0x605df56..0x605df78): test %r12 + cmp %rax,%r12 + jae on u64
    mem = m.Memory()
    sub = mem.alloc(0x950)
    m.arena_subinit(mem, sub, 0x2500, 0, (1 << 64) + 0x1000)
    check(mem.read_qword(sub + 0x8D8) == 0x3000, "arena_subinit wraps rcx mod 2^64 and rounds aligned 0x2500 up to 0x3000")

    mem2 = m.Memory()
    sub2 = mem2.alloc(0x950)
    m.arena_subinit(mem2, sub2, 0x2500, 0, -1)
    check(mem2.read_qword(sub2 + 0x8D8) == 0xFFFFFFFFFFFFFFFF, "arena_subinit u64(-1) >= aligned keeps u64(-1)")

    print("all %d u64 checks passed" % CHECKS)


if __name__ == "__main__":
    main()
