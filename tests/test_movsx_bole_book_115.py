import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import book_insert_ring_115  # noqa: E402

MODULES = (bole_rate115, book_insert_ring_115)


class StubMemory:
    def __init__(self):
        self.data = {}

    def read(self, addr, count):
        return int.from_bytes(
            bytes(self.data.get(addr + i, 0) for i in range(count)), "little")

    def write(self, addr, count, value):
        for i in range(count):
            self.data[addr + i] = value >> (8 * i) & 0xFF


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, rax=0, rcx=0, mem=None):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = rax
    machine.regs[1] = rcx
    machine.xmm = [0] * 16
    machine.memory = StubMemory()
    for addr, byte in (mem or {}).items():
        machine.memory.data[addr] = byte
    machine.step(decode(module, hex_bytes))
    return machine


class MovsxTests(unittest.TestCase):
    def test_decode_widths(self):
        for module in MODULES:
            # gcc+objdump: movsx eax,cl = 0f be c1, movsx rax,cl =
            # 48 0f be c1, movsx eax,cx = 0f bf c1, movsx rax,[rcx]
            # word = 48 0f bf 01, movsx ax,cl = 66 0f be c1. All were
            # undecodable; only the MOVZX 0F B6/B7 siblings decoded.
            row = decode(module, "0fbec1")
            self.assertEqual((row.op, row.size, row.width, row.cc, row.a, row.b),
                             ("movsx", 3, 4, 1, ("r", 0), ("r", 1)))
            row = decode(module, "480fbec1")
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             ("movsx", 4, 8, 1))
            row = decode(module, "0fbfc1")
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             ("movsx", 3, 4, 2))
            row = decode(module, "480fbf01")
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             ("movsx", 4, 8, 2))
            self.assertEqual(row.a, ("r", 0))
            self.assertEqual(row.b[0], "m")
            row = decode(module, "660fbec1")
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             ("movsx", 4, 2, 1))

    def test_execute_sign_extends(self):
        for module in MODULES:
            # Byte source sign-extends into r32 (upper half cleared)
            # and into r64 under REX.W; positive values stay positive.
            machine = run(module, "0fbec1", rax=0xDEADBEEF00000000, rcx=0x80)
            self.assertEqual(machine.regs[0], 0xFFFFFF80)
            machine = run(module, "480fbec1", rcx=0x80)
            self.assertEqual(machine.regs[0], 0xFFFFFFFFFFFFFF80)
            machine = run(module, "0fbec1", rcx=0x7F)
            self.assertEqual(machine.regs[0], 0x7F)
            # Word source sign-extends from bit 15.
            machine = run(module, "0fbfc1", rcx=0x8001)
            self.assertEqual(machine.regs[0], 0xFFFF8001)
            machine = run(module, "480fbfc1", rcx=0x7FFF)
            self.assertEqual(machine.regs[0], 0x7FFF)
            # 16-bit destination merges into the low word only.
            machine = run(module, "660fbec1", rax=0xDEADBEEF00000000, rcx=0x80)
            self.assertEqual(machine.regs[0], 0xDEADBEEF0000FF80)

    def test_execute_memory_source(self):
        for module in MODULES:
            mem = {0x4000: 0x01, 0x4001: 0x80}
            machine = run(module, "480fbf01", rcx=0x4000, mem=mem)
            self.assertEqual(machine.regs[0], 0xFFFFFFFFFFFF8001)
            machine = run(module, "0fbe01", rcx=0x4000, mem={0x4000: 0x80})
            self.assertEqual(machine.regs[0], 0xFFFFFF80)


if __name__ == "__main__":
    unittest.main()
