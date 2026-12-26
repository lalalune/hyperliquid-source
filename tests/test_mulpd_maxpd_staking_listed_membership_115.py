#!/usr/bin/env python3
"""MULPD/MAXPD (66 0F 59/5F) in node #115 evaluators.

Intel SDM: MULPD multiplies the two packed doubles lane by lane and
MAXPD returns the destination lane only when it is strictly greater
than the source lane (a NaN or equal lane yields the source). Both
tools decoded the siblings ADDPD (66 0F 58) and DIVPD (66 0F 5E)
but refused 66 0f 59 c1 / 66 0f 5f c1 as undecodable.
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("staking_listed_set115"),
         load("staking_membership_request115"))


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack(low, high):
    return bits(low) | bits(high) << 64


class FakeMemory:
    def __init__(self, data=b""):
        self.data = bytearray(data + b"\x00" * 64)

    def read(self, addr, count):
        return int.from_bytes(self.data[addr:addr + count], "little")

    def bytes_at(self, addr, count):
        return bytes(self.data[addr:addr + count])

    def write(self, addr, count, value):
        self.data[addr:addr + count] = value.to_bytes(count, "little")


def run(mod, hexcode, xmm=None, mem=b""):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.memory = FakeMemory(mem)
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    nxt = mach.step(row)
    return row, mach, nxt


class MulpdMaxpd(unittest.TestCase):
    def test_mulpd_lanes_and_memory_source(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f59c1",  # mulpd %xmm1,%xmm0
                                 xmm={0: pack(2.0, -3.0),
                                      1: pack(4.0, 0.5)})
            self.assertEqual(row.op, "mulpd")
            self.assertEqual(mach.xmm[0], pack(8.0, -1.5))
            self.assertEqual(nxt, 0x1004)
            mem = pack(0.25, 10.0).to_bytes(16, "little")
            row, mach, _ = run(mod, "660f5900",  # mulpd (%rax),%xmm0
                               xmm={0: pack(8.0, -1.5)}, mem=mem)
            self.assertEqual(mach.xmm[0], pack(2.0, -15.0))

    def test_maxpd_strictly_greater_and_nan_source(self):
        for mod in TOOLS:
            row, mach, _ = run(mod, "660f5fc1",  # maxpd %xmm1,%xmm0
                               xmm={0: pack(5.0, -1.0),
                                    1: pack(3.0, 2.0)})
            self.assertEqual(row.op, "maxpd")
            self.assertEqual(mach.xmm[0], pack(5.0, 2.0))
            nan = float("nan")
            row, mach, _ = run(mod, "660f5fc1",
                               xmm={0: pack(nan, 1.0),
                                    1: pack(7.0, nan)})
            low = struct.unpack("<d", struct.pack(
                "<Q", mach.xmm[0] & ((1 << 64) - 1)))[0]
            high = struct.unpack("<d", struct.pack(
                "<Q", mach.xmm[0] >> 64))[0]
            self.assertEqual(low, 7.0)   # NaN dest yields source
            self.assertNotEqual(high, high)  # NaN source returned

    def test_extended_dest(self):
        for mod in TOOLS:
            # 66 44 0f 59 c1: mulpd %xmm1,%xmm8 (REX.R)
            row, mach, _ = run(mod, "66440f59c1",
                               xmm={8: pack(3.0, 3.0),
                                    1: pack(3.0, -2.0)})
            self.assertEqual(row.a, ("x", 8))
            self.assertEqual(mach.xmm[8], pack(9.0, -6.0))

    def test_siblings(self):
        for mod in TOOLS:
            row, mach, _ = run(mod, "660f58c1",  # addpd regression
                               xmm={0: pack(1.5, 2.5),
                                    1: pack(0.5, -2.5)})
            self.assertEqual(mach.xmm[0], pack(2.0, 0.0))
            row, mach, _ = run(mod, "660f5ec1",  # divpd regression
                               xmm={0: pack(8.0, 9.0),
                                    1: pack(2.0, 3.0)})
            self.assertEqual(mach.xmm[0], pack(4.0, 3.0))


if __name__ == "__main__":
    unittest.main()
