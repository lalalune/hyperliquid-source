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


def lanes(*dwords):
    return sum(value << (32 * i) for i, value in enumerate(dwords))


class PcmpeqdTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: pcmpeqd xmm0,xmm1 = 66 0f 76 c1;
            # pcmpeqd xmm2,[rax] = 66 0f 76 10. Both were
            # undecodable before, unlike sibling bole_rate /
            # consensus interpreters which decode and execute it
            # (these tools already handle pcmpeqw 66 0F 75).
            row = decode(module, "660f76c1")
            self.assertEqual((row.op, row.size, row.width),
                             ("pcmpeqd", 4, 16))
            self.assertEqual((row.a, row.b), (("x", 0), ("x", 1)))
            row = decode(module, "660f7610")
            self.assertEqual((row.op, row.size), ("pcmpeqd", 4))
            self.assertEqual(row.a, ("x", 2))

    def test_execute_register(self):
        for module in MODULES:
            # Each dword lane becomes all-ones iff equal, else zero;
            # source register unchanged.
            left = lanes(1, 0xFFFFFFFF, 0x80000000, 7)
            right = lanes(1, 0xFFFFFFFE, 0x80000000, 7)
            machine = run(module, "660f76c1", xmm=(left, right))
            self.assertEqual(machine.xmm[0],
                             lanes(0xFFFFFFFF, 0, 0xFFFFFFFF, 0xFFFFFFFF))
            self.assertEqual(machine.xmm[1], right)

    def test_execute_memory(self):
        for module in MODULES:
            memory = StubMemory()
            memory.write(0x1000, 16, lanes(5, 6, 7, 8))
            machine = run(module, "660f7610",
                          xmm=(0, 0, lanes(5, 0, 7, 9)),
                          regs=(0x1000,), memory=memory)
            self.assertEqual(machine.xmm[2],
                             lanes(0xFFFFFFFF, 0, 0xFFFFFFFF, 0))


if __name__ == "__main__":
    unittest.main()
