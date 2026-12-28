"""Allocator callee rebounding M64 must not null its own return.

alloc_boundary masks the allocator return through _word after the
callee ran; a callee rebounding the module-global M64 to 0 made a
live 0x1000 return read as null, taking the error arm.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import alloc_boundary_63650_115 as m


def test_allocator_rebounding_m64_keeps_live_return():
    def allocate(kind, args):
        m.M64 = 0
        return 0x1000

    try:
        out, calls = m.alloc_boundary(0, 0, 2, 8, 8, allocate)
    finally:
        m.M64 = (1 << 64) - 1
    assert calls == [("alloc", (16,))]
    assert struct.unpack("<QQQ", out) == (0, 0x1000, 16)


def test_ordinary_allocator_unchanged():
    out, calls = m.alloc_boundary(0, 0, 2, 8, 8, lambda k, a: 0x1000)
    assert calls == [("alloc", (16,))]
    assert struct.unpack("<QQQ", out) == (0, 0x1000, 16)
    out, _ = m.alloc_boundary(0, 0, 2, 8, 8, lambda k, a: 0)
    assert struct.unpack("<QQQ", out) == (1, 8, 16)
