import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_slab_link_115  # noqa: E402

MODULES = (bole_index_writer_115, book_slab_link_115)


def pack4(values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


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


class AddpsSubpsTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: addps xmm0,xmm1 = 0f 58 c1;
            # addps xmm2,[rax] = 0f 58 10; subps xmm0,xmm1 = 0f 5c c1;
            # subps xmm2,[rax] = 0f 5c 10. The bare packed-single
            # forms were undecodable even though the F3 scalar
            # (addss/subss) and 66 packed-double (addpd/subpd)
            # siblings were already handled.
            row = decode(module, "0f58c1")
            self.assertEqual((row.op, row.size, row.width), ("addps", 3, 16))
            self.assertEqual((row.a, row.b), (("x", 0), ("x", 1)))
            row = decode(module, "0f5810")
            self.assertEqual((row.op, row.size, row.a), ("addps", 3, ("x", 2)))
            row = decode(module, "0f5cc1")
            self.assertEqual((row.op, row.size, row.width), ("subps", 3, 16))
            row = decode(module, "0f5c10")
            self.assertEqual((row.op, row.size, row.a), ("subps", 3, ("x", 2)))

    def test_execute_addps(self):
        for module in MODULES:
            left = pack4([1.5, -2.0, 0.25, 100.0])
            right = pack4([0.5, 2.0, -0.25, -40.0])
            machine = run(module, "0f58c1", xmm=(left, right))
            self.assertEqual(machine.xmm[0], pack4([2.0, 0.0, 0.0, 60.0]))
            self.assertEqual(machine.xmm[1], right)

    def test_execute_subps(self):
        for module in MODULES:
            left = pack4([1.5, -2.0, 0.25, 100.0])
            right = pack4([0.5, 2.0, -0.25, -40.0])
            machine = run(module, "0f5cc1", xmm=(left, right))
            self.assertEqual(machine.xmm[0], pack4([1.0, -4.0, 0.5, 140.0]))

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            right = pack4([1.0, 1.0, 1.0, 1.0])
            memory.write(0x1000, 16, right)
            left = pack4([2.0, 3.0, 4.0, 5.0])
            machine = run(module, "0f5810", xmm=(0, 0, left),
                          regs=(0x1000,), memory=memory)
            self.assertEqual(machine.xmm[2], pack4([3.0, 4.0, 5.0, 6.0]))


if __name__ == "__main__":
    unittest.main()
