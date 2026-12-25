#!/usr/bin/env python3
"""Holder-teardown key-free tests for tools/skiplist_rep_factory_115.py.

Owner window 0x5f10560..0x5f1059b: the first operator delete takes the
key pointer loaded from record+0x00, not the record address; the second
takes the record-vector buffer.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import skiplist_rep_factory_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def test_heap_key_free():
    mem = m.Memory()
    holder = mem.alloc(m.HOLDER_SIZE)
    m.build_holder(mem, holder, 0)
    rec = mem.read_qword(holder + 0x08)
    frees = m.destroy_holder(mem, holder)
    check(len(frees) == 2, "key free then vector free")
    # 0x5f10590..0x5f1059b: the vector buffer is freed last.
    check(frees[1] == (rec, 0x30), "vector buffer freed")
    # 0x5f10560: rdi = *(record), a separate allocation.
    check(frees[0][0] != rec, "record address is not freed as the key")
    check(frees[0] == (mem.read_qword(rec), 0x17), "heap key freed")
    text = bytes(mem.read_byte(frees[0][0] + i) for i in range(0x17))
    check(text == b"SkipListFactoryOptions\0", "freed buffer is the key")
    # 0x60644ca / 0x60644e9 -> 0x6099878: the record's two pointers.
    check(mem.read_qword(rec + 0x20) == holder + 0x20, "record +0x20")
    check(mem.read_qword(rec + 0x28) == m.HOLDER_RECORD_B, "record +0x28")


def test_inline_key_not_freed():
    # 0x5f10563..0x5f1056a: ptr == record+0x10 skips the key free.
    mem = m.Memory()
    holder = mem.alloc(m.HOLDER_SIZE)
    m.build_holder(mem, holder, 0)
    rec = mem.read_qword(holder + 0x08)
    mem.write_qword(rec, rec + 0x10)
    check(m.destroy_holder(mem, holder) == [(rec, 0x30)],
          "inline key: only the vector buffer is freed")


def test_owner_window():
    mem = m.Memory()
    owner = mem.alloc(0x2000)
    factory = mem.alloc(m.HOLDER_SIZE)
    m.build_holder(mem, factory, 7)
    _, _, frees = m.owner_build_products(
        mem, factory, owner, owner + 0xA0, 0x55, 0x66,
        m.ArenaAllocator(mem))
    check(frees[0][0] != frees[1][0], "owner window has no double free")
    check([size for _, size in frees] == [0x17, 0x30], "free sizes")


def main():
    test_heap_key_free()
    test_inline_key_not_freed()
    test_owner_window()
    print("all %d checks passed" % CHECKS)


if __name__ == "__main__":
    main()
