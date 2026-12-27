import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import book_peer_links_115  # noqa: E402

MODULES = (book_insert_ring_115, book_peer_links_115)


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


def interleave_low_bytes(left, right):
    return sum((((left >> (8 * i)) & 0xFF) |
                ((right >> (8 * i)) & 0xFF) << 8) << (16 * i)
               for i in range(8))


class PunpcklbwTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: punpcklbw xmm0,xmm1 = 66 0f 60 c1;
            # punpcklbw xmm2,[rax] = 66 0f 60 10. Both were
            # undecodable before, unlike sibling bole_index_writer
            # which decodes and executes it (these tools already
            # handle punpcklwd 66 0F 61 / punpckldq 66 0F 62).
            row = decode(module, "660f60c1")
            self.assertEqual((row.op, row.size, row.width),
                             ("punpcklbw", 4, 16))
            self.assertEqual((row.a, row.b), (("x", 0), ("x", 1)))
            row = decode(module, "660f6010")
            self.assertEqual((row.op, row.size), ("punpcklbw", 4))
            self.assertEqual(row.a, ("x", 2))

    def test_execute_register(self):
        for module in MODULES:
            # Low 8 bytes of each operand interleave into 8 words;
            # high bytes are dropped, source unchanged.
            left = 0xFFEE_DDCC_BBAA_9988_7766_5544_3322_1100
            right = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210
            machine = run(module, "660f60c1", xmm=(left, right))
            self.assertEqual(machine.xmm[0],
                             interleave_low_bytes(left, right))
            self.assertEqual(machine.xmm[0] & 0xFFFF, 0x1000)
            self.assertEqual(machine.xmm[1], right)

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            right = 0xA0A1_A2A3_A4A5_A6A7_A8A9_AAAB_ACAD_AEAF
            memory.write(0x1000, 16, right)
            left = 0x0001_0203_0405_0607_0809_0A0B_0C0D_0E0F
            machine = run(module, "660f6010",
                          xmm=(0, 0, left),
                          regs=(0x1000,), memory=memory)
            self.assertEqual(machine.xmm[2],
                             interleave_low_bytes(left, right))


if __name__ == "__main__":
    unittest.main()
