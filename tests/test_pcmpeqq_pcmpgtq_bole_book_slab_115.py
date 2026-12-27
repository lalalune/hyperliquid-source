import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115  # noqa: E402
import book_slab_link_115  # noqa: E402

MODULES = (bole_index_writer_115, book_slab_link_115)
MASK64 = (1 << 64) - 1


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


class PcmpeqqPcmpgtqTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: pcmpeqq xmm0,xmm1 = 66 0f 38 29 c1;
            # pcmpeqq xmm2,[rax] = 66 0f 38 29 10;
            # pcmpgtq xmm0,xmm1 = 66 0f 38 37 c1;
            # pcmpgtq xmm2,[rax] = 66 0f 38 37 10. Both were
            # undecodable (0F38 handled only CRC32), unlike the
            # pcmpeqb/w/d and pcmpgtb/w/d siblings already handled.
            row = decode(module, "660f3829c1")
            self.assertEqual((row.op, row.size, row.width),
                             ("pcmpeqq", 5, 16))
            self.assertEqual((row.a, row.b), (("x", 0), ("x", 1)))
            row = decode(module, "660f382910")
            self.assertEqual((row.op, row.size), ("pcmpeqq", 5))
            self.assertEqual(row.a, ("x", 2))
            row = decode(module, "660f3837c1")
            self.assertEqual((row.op, row.size, row.width),
                             ("pcmpgtq", 5, 16))
            row = decode(module, "660f383710")
            self.assertEqual((row.op, row.size), ("pcmpgtq", 5))
            self.assertEqual(row.a, ("x", 2))

    def test_execute_pcmpeqq(self):
        for module in MODULES:
            # Low qwords equal -> all ones; high qwords differ -> 0.
            left = (0x1122_3344_5566_7788 << 64) | 0xDEAD_BEEF_CAFE_F00D
            right = (0x99AA_BBCC_DDEE_FF00 << 64) | 0xDEAD_BEEF_CAFE_F00D
            machine = run(module, "660f3829c1", xmm=(left, right))
            self.assertEqual(machine.xmm[0], MASK64)
            self.assertEqual(machine.xmm[1], right)

    def test_execute_pcmpgtq_signed(self):
        for module in MODULES:
            # Signed qword compare: low -1 > -2 (true), high
            # INT64_MIN > 1 is false (unsigned would say true).
            left = (1 << 63) | MASK64
            right = (1 << 64) | (MASK64 - 1)
            machine = run(module, "660f3837c1", xmm=(left, right))
            self.assertEqual(machine.xmm[0], MASK64)
            self.assertEqual(machine.xmm[1], right)

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            right = (5 << 64) | 7
            memory.write(0x1000, 16, right)
            left = (5 << 64) | 9
            machine = run(module, "660f383710",
                          xmm=(0, 0, left),
                          regs=(0x1000,), memory=memory)
            # Low 9 > 7 true, high 5 > 5 false.
            self.assertEqual(machine.xmm[2], MASK64)


if __name__ == "__main__":
    unittest.main()
