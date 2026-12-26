#!/usr/bin/env python3
"""MINPD (66 0F 5D) in two #115 hl-quantities tools.

Both interpreters decode and execute the siblings MAXPD
(66 0F 5F) and scalar MINSD (F2 0F 5D), but the packed-double
minimum fell through to "undecodable opcode 0xf".  Per Intel SDM,
MINPD returns the second operand lane when either lane is NaN or
the lanes compare equal, so -0.0/+0.0 keeps the source sign --
the same rule the existing MAXPD lane code already implements.
The no-prefix MINPS form (0F 5D) stays unmodelled.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name, _attr in (("elf_index", "sections"),
                     ("fde_extents", "eh_frame_records")):
    _stub = types.ModuleType(_name)
    setattr(_stub, _attr, lambda *a, **k: [])
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hl_quantities_ring_map_115"),
           load("hl_quantities_deploy_dispatch_115")]


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def pack(lo, hi):
    return bits(lo) | bits(hi) << 64


class Image:
    """Minimal stand-in: code at 0x1000, then RET."""

    def __init__(self, code):
        self.blob = code + b"\xc3" + b"\x90" * 64

    def offset(self, va):
        return va - 0x1000


def run(module, code, xmm=None, mem=None):
    machine = module.Machine(Image(code), {})
    for idx, val in (xmm or {}).items():
        machine.xmm[idx] = val
    for addr, val in (mem or []):
        machine.memory.write(addr, 16, val)
    machine.run(0x1000, {3: module.HEAP_BASE})
    return machine


class MinpdTest(unittest.TestCase):
    def test_siblings_run(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("660f5fc1"),
                    {0: pack(3.0, -1.0), 1: pack(2.0, 5.0)})
            self.assertEqual(m.xmm[0], pack(3.0, 5.0), module.__name__)
            m = run(module, bytes.fromhex("f20f5dc1"),
                    {0: pack(3.0, -1.0), 1: pack(2.0, 5.0)})
            self.assertEqual(m.xmm[0], pack(2.0, -1.0), module.__name__)

    def test_minpd_lanes(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("660f5dc1"),
                    {0: pack(3.0, -1.0), 1: pack(2.0, 5.0)})
            self.assertEqual(m.xmm[0], pack(2.0, -1.0), module.__name__)
            self.assertEqual(m.xmm[1], pack(2.0, 5.0))  # source intact
            m = run(module, bytes.fromhex("660f5dc1"),
                    {0: pack(float("-inf"), 0.0), 1: pack(1.0, float("inf"))})
            self.assertEqual(m.xmm[0], pack(float("-inf"), 0.0),
                             module.__name__)

    def test_minpd_nan_and_signed_zero_take_source(self):
        nan = float("nan")
        for module in MODULES:
            # NaN in destination lane: source lane wins.
            m = run(module, bytes.fromhex("660f5dc1"),
                    {0: pack(nan, 1.0), 1: pack(2.0, nan)})
            self.assertEqual(m.xmm[0] & ((1 << 64) - 1), bits(2.0),
                             module.__name__)
            # NaN in source lane: source (NaN) wins, bits preserved.
            self.assertEqual(m.xmm[0] >> 64, bits(nan), module.__name__)
            # Equal zeros: source sign wins both ways.
            m = run(module, bytes.fromhex("660f5dc1"),
                    {0: pack(-0.0, 0.0), 1: pack(0.0, -0.0)})
            self.assertEqual(m.xmm[0], pack(0.0, -0.0), module.__name__)

    def test_minpd_memory_and_rex_source(self):
        for module in MODULES:
            src = pack(2.0, 5.0)
            m = run(module, bytes.fromhex("660f5d03"),
                    {0: pack(3.0, -1.0)}, [(module.HEAP_BASE, src)])
            self.assertEqual(m.xmm[0], pack(2.0, -1.0), module.__name__)
            self.assertEqual(m.memory.read(module.HEAP_BASE, 16), src)
            # minpd xmm0, xmm9 (REX.R via 41 after 66)
            m = run(module, bytes.fromhex("66410f5dc1"),
                    {0: pack(3.0, -1.0), 9: pack(2.0, 5.0)})
            self.assertEqual(m.xmm[0], pack(2.0, -1.0), module.__name__)

    def test_minps_neighbour_still_unmodelled(self):
        for module in MODULES:
            with self.assertRaises(Exception, msg=module.__name__):
                run(module, bytes.fromhex("0f5dc1"),
                    {0: pack(3.0, -1.0), 1: pack(2.0, 5.0)})


if __name__ == "__main__":
    unittest.main()
