import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_slab_link_115  # noqa: E402

MODULES = (bole_index_writer_115, book_slab_link_115)


def f32(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def pack(values, size):
    fn = f32 if size == 4 else f64
    return sum(fn(v) << (8 * size * i) for i, v in enumerate(values))


class StubMemory:
    def __init__(self):
        self.data = {}

    def read(self, addr, count):
        return int.from_bytes(
            bytes(self.data.get(addr + i, 0) for i in range(count)), "little")

    def bytes_at(self, addr, count):
        return bytes(self.data.get(addr + i, 0) for i in range(count))

    def write(self, addr, count, value):
        for i in range(count):
            self.data[addr + i] = value >> (8 * i) & 0xFF


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, xmm=(), regs=(), memory=None):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = list(regs) + [0] * (16 - len(regs))
    machine.xmm = list(xmm) + [0] * (16 - len(xmm))
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.memory = memory or StubMemory()
    machine.step(decode(module, hex_bytes))
    return machine


class RoundTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: roundps xmm0,xmm1,1 = 66 0f 3a 08 c1 01;
            # roundps xmm2,[rax],2 = 66 0f 3a 08 10 02;
            # roundpd xmm0,xmm1,3 = 66 0f 3a 09 c1 03;
            # roundss xmm0,xmm1,1 = 66 0f 3a 0a c1 01;
            # roundsd xmm0,xmm1,2 = 66 0f 3a 0b c1 02.
            # The whole 66 0F 3A map was undecodable in both.
            for code, op, width, imm in (
                    ("660f3a08c101", "roundps", 16, 1),
                    ("660f3a081002", "roundps", 16, 2),
                    ("660f3a09c103", "roundpd", 16, 3),
                    ("660f3a0ac101", "roundss", 4, 1),
                    ("660f3a0bc102", "roundsd", 8, 2)):
                row = decode(module, code)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 (op, width, 6, imm))

    def test_roundps_modes(self):
        src = pack((1.5, 2.5, -1.5, -2.5), 4)
        want = {0: (2.0, 2.0, -2.0, -2.0),   # nearest even
                1: (1.0, 2.0, -2.0, -3.0),   # floor
                2: (2.0, 3.0, -1.0, -2.0),   # ceil
                3: (1.0, 2.0, -1.0, -2.0)}   # truncate
        for module in MODULES:
            for imm, values in want.items():
                machine = run(module, "660f3a08c10%d" % imm, xmm=(0, src))
                self.assertEqual(machine.xmm[0], pack(values, 4))

    def test_roundpd_and_specials(self):
        for module in MODULES:
            src = pack((1.5, -0.5), 8)
            machine = run(module, "660f3a09c100", xmm=(0, src))
            self.assertEqual(machine.xmm[0], pack((2.0, -0.0), 8))
            # imm8[2] set: MXCSR default nearest-even.
            machine = run(module, "660f3a09c105", xmm=(0, src))
            self.assertEqual(machine.xmm[0], pack((2.0, -0.0), 8))
            src = pack((math.inf, math.nan), 8)
            machine = run(module, "660f3a09c101", xmm=(0, src))
            self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), f64(math.inf))
            self.assertTrue(math.isnan(
                struct.unpack("<d", struct.pack(
                    "<Q", machine.xmm[0] >> 64))[0]))

    def test_scalar_keeps_upper(self):
        for module in MODULES:
            dst = pack((9.0, 8.0, 7.0, 6.0), 4)
            src = pack((1.9, 0.0, 0.0, 0.0), 4)
            machine = run(module, "660f3a0ac101", xmm=(dst, src))
            self.assertEqual(machine.xmm[0],
                             pack((1.0, 8.0, 7.0, 6.0), 4))
            dst = pack((9.0, 8.0), 8)
            src = pack((1.1, 0.0), 8)
            machine = run(module, "660f3a0bc102", xmm=(dst, src))
            self.assertEqual(machine.xmm[0], pack((2.0, 8.0), 8))

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            memory.write(0x1000, 16, pack((1.5, 2.5, -1.5, -2.5), 4))
            # roundps xmm2,[rax],2 = ceil.
            machine = run(module, "660f3a081002", regs=(0x1000,),
                          memory=memory)
            self.assertEqual(machine.xmm[2],
                             pack((2.0, 3.0, -1.0, -2.0), 4))


if __name__ == "__main__":
    unittest.main()
