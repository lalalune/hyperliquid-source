#!/usr/bin/env python3
"""SUBPS (0F 5C) in two #115 tools (gas-auction, hl-storage).

Both interpreters decode and execute the siblings SUBPD
(66 0F 5C) and scalar SUBSS (F3 0F 5C), but the packed-single
subtraction fell through to "undecodable opcode 0xf".  Per Intel
SDM, SUBPS subtracts the four single-precision lanes; a NaN
operand propagates quieted (first NaN wins, as in the existing
SUBSS lane code) and inf - inf yields the indefinite QNaN.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", ("sections",)),
                      ("fde_extents", ("eh_frame_records", "fde_extents"))):
    _stub = types.ModuleType(_name)
    for _attr in _attrs:
        setattr(_stub, _attr, lambda *a, **k: [])
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("gas_auction_price"),
           load("hl_storage_owned_home_path_115")]


def bits32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]


def pack4(a, b, c, d):
    return bits32(a) | bits32(b) << 32 | bits32(c) << 64 | bits32(d) << 96


def bits64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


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


class SubpsTest(unittest.TestCase):
    def test_siblings_run(self):
        for module in MODULES:
            # subpd xmm0, xmm1
            m = run(module, bytes.fromhex("660f5cc1"),
                    {0: bits64(3.0) | bits64(-1.0) << 64,
                     1: bits64(2.0) | bits64(5.0) << 64})
            self.assertEqual(m.xmm[0],
                             bits64(1.0) | bits64(-6.0) << 64,
                             module.__name__)
            # subss xmm0, xmm1: low lane only, upper bits preserved
            m = run(module, bytes.fromhex("f30f5cc1"),
                    {0: pack4(3.0, 9.0, 9.0, 9.0),
                     1: pack4(2.0, 1.0, 1.0, 1.0)})
            self.assertEqual(m.xmm[0], pack4(1.0, 9.0, 9.0, 9.0),
                             module.__name__)

    def test_subps_lanes(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0f5cc1"),
                    {0: pack4(3.0, -1.0, 0.5, 10.0),
                     1: pack4(2.0, 5.0, 0.25, -10.0)})
            self.assertEqual(m.xmm[0], pack4(1.0, -6.0, 0.25, 20.0),
                             module.__name__)
            self.assertEqual(m.xmm[1], pack4(2.0, 5.0, 0.25, -10.0))

    def test_subps_nan_and_inf(self):
        inf = float("inf")
        for module in MODULES:
            # inf - inf in lane 0 -> indefinite QNaN; inf - 1 lane 1;
            # -0 - 0 lane 2 -> -0; 1 - inf lane 3 -> -inf.
            m = run(module, bytes.fromhex("0f5cc1"),
                    {0: pack4(inf, inf, -0.0, 1.0),
                     1: pack4(inf, 1.0, 0.0, inf)})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFC00000,
                             module.__name__)
            self.assertEqual(m.xmm[0] >> 32,
                             pack4(0.0, inf, -0.0, -inf) >> 32,
                             module.__name__)
            # Signalling NaN source lane propagates quieted.
            m = run(module, bytes.fromhex("0f5cc1"),
                    {0: pack4(1.0, 1.0, 1.0, 1.0),
                     1: 0x7F800001 | pack4(0.0, 0.0, 0.0, 0.0)})
            self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001,
                             module.__name__)

    def test_subps_memory_and_rex_source(self):
        for module in MODULES:
            src = pack4(2.0, 5.0, 0.25, -10.0)
            m = run(module, bytes.fromhex("0f5c03"),
                    {0: pack4(3.0, -1.0, 0.5, 10.0)},
                    [(module.HEAP_BASE, src)])
            self.assertEqual(m.xmm[0], pack4(1.0, -6.0, 0.25, 20.0),
                             module.__name__)
            self.assertEqual(m.memory.read(module.HEAP_BASE, 16), src)
            # subps xmm0, xmm9 (REX.B via 41)
            m = run(module, bytes.fromhex("410f5cc1"),
                    {0: pack4(3.0, -1.0, 0.5, 10.0),
                     9: pack4(2.0, 5.0, 0.25, -10.0)})
            self.assertEqual(m.xmm[0], pack4(1.0, -6.0, 0.25, 20.0),
                             module.__name__)

    def test_neighbour_addps_still_unmodelled(self):
        for module in MODULES:
            with self.assertRaises(Exception, msg=module.__name__):
                run(module, bytes.fromhex("0f58c1"),
                    {0: pack4(3.0, -1.0, 0.5, 10.0),
                     1: pack4(2.0, 5.0, 0.25, -10.0)})


if __name__ == "__main__":
    unittest.main()
