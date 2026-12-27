import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_slab_link_115  # noqa: E402

MODULES = (bole_index_writer_115, book_slab_link_115)


def lanes(values, size):
    return sum(v << (8 * size * i) for i, v in enumerate(values))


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


class BlendTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: blendps xmm0,xmm1,5 = 66 0f 3a 0c c1 05;
            # blendps xmm2,[rax],0xa = 66 0f 3a 0c 10 0a;
            # blendpd xmm0,xmm1,1 = 66 0f 3a 0d c1 01;
            # pblendw xmm0,xmm1,0x81 = 66 0f 3a 0e c1 81. The whole
            # 66 0F 3A map was undecodable in both interpreters.
            row = decode(module, "660f3a0cc105")
            self.assertEqual((row.op, row.size, row.width, row.target),
                             ("blendps", 6, 16, 5))
            self.assertEqual((row.a, row.b), (("x", 0), ("x", 1)))
            row = decode(module, "660f3a0c100a")
            self.assertEqual((row.op, row.size, row.a, row.target),
                             ("blendps", 6, ("x", 2), 0xA))
            row = decode(module, "660f3a0dc101")
            self.assertEqual((row.op, row.size, row.target),
                             ("blendpd", 6, 1))
            row = decode(module, "660f3a0ec181")
            self.assertEqual((row.op, row.size, row.target),
                             ("pblendw", 6, 0x81))

    def test_execute_blendps(self):
        for module in MODULES:
            left = lanes([0xA0, 0xA1, 0xA2, 0xA3], 4)
            right = lanes([0xB0, 0xB1, 0xB2, 0xB3], 4)
            # imm8 0x5 = 0101b: lanes 0 and 2 from source.
            machine = run(module, "660f3a0cc105", xmm=(left, right))
            self.assertEqual(machine.xmm[0],
                             lanes([0xB0, 0xA1, 0xB2, 0xA3], 4))
            self.assertEqual(machine.xmm[1], right)

    def test_execute_blendpd(self):
        for module in MODULES:
            left = lanes([0xA0, 0xA1], 8)
            right = lanes([0xB0, 0xB1], 8)
            # imm8 0x1: low qword from source, high kept.
            machine = run(module, "660f3a0dc101", xmm=(left, right))
            self.assertEqual(machine.xmm[0], lanes([0xB0, 0xA1], 8))

    def test_execute_pblendw(self):
        for module in MODULES:
            left = lanes([0xA0 + i for i in range(8)], 2)
            right = lanes([0xB0 + i for i in range(8)], 2)
            # imm8 0x81: word lanes 0 and 7 from source.
            machine = run(module, "660f3a0ec181", xmm=(left, right))
            want = [0xB0] + [0xA0 + i for i in range(1, 7)] + [0xB7]
            self.assertEqual(machine.xmm[0], lanes(want, 2))

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            right = lanes([0xB0, 0xB1, 0xB2, 0xB3], 4)
            memory.write(0x1000, 16, right)
            left = lanes([0xA0, 0xA1, 0xA2, 0xA3], 4)
            # blendps xmm2,[rax],0xa: lanes 1 and 3 from memory.
            machine = run(module, "660f3a0c100a", xmm=(0, 0, left),
                          regs=(0x1000,), memory=memory)
            self.assertEqual(machine.xmm[2],
                             lanes([0xA0, 0xB1, 0xA2, 0xB3], 4))


if __name__ == "__main__":
    unittest.main()
