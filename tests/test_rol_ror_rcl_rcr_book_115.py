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

    def write(self, addr, count, value):
        for i in range(count):
            self.data[addr + i] = value >> (8 * i) & 0xFF


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, rax=0, rcx=0, cf=False, mem=None):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = rax
    machine.regs[1] = rcx
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.cf = cf
    machine.memory = StubMemory()
    for addr, byte in (mem or {}).items():
        machine.memory.data[addr] = byte
    machine.step(decode(module, hex_bytes))
    return machine


class RotateTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: rol/ror/rcl/rcr eax,1 = d1 c0/c8/d0/d8,
            # rol eax,cl = d3 c0, rol al,cl = d2 c0, rol rax,cl =
            # 48 d3 c0, rol eax,5 = c1 c0 05, rol al,1 = d0 c0.
            # All raised "unsupported shift"/undecodable before: the
            # shift group only mapped shl/shr/sar and D2 was absent,
            # unlike sibling bole_rate/book_peer_clear interpreters.
            for hex_bytes, op, size, width in (
                    ("d1c0", "rol", 2, 4), ("d1c8", "ror", 2, 4),
                    ("d1d0", "rcl", 2, 4), ("d1d8", "rcr", 2, 4),
                    ("d3c0", "rol", 2, 4), ("d2c0", "rol", 2, 1),
                    ("d2d8", "rcr", 2, 1), ("48d3c0", "rol", 3, 8),
                    ("c1c005", "rol", 3, 4), ("d0c0", "rol", 2, 1)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width),
                                 (op, size, width), hex_bytes)

    def test_execute_rotates(self):
        for module in MODULES:
            # rol eax,1 wraps the sign bit into bit 0 and CF.
            machine = run(module, "d1c0", rax=0x80000001)
            self.assertEqual(machine.regs[0], 0x00000003)
            self.assertTrue(machine.cf)
            # ror eax,1 wraps bit 0 into the sign bit and CF.
            machine = run(module, "d1c8", rax=0x00000001)
            self.assertEqual(machine.regs[0], 0x80000000)
            self.assertTrue(machine.cf)
            # rcl eax,1 rotates through CF (set here).
            machine = run(module, "d1d0", rax=0x80000000, cf=True)
            self.assertEqual(machine.regs[0], 0x00000001)
            self.assertTrue(machine.cf)
            # rcr eax,1 rotates CF into the sign bit.
            machine = run(module, "d1d8", rax=0x00000001, cf=True)
            self.assertEqual(machine.regs[0], 0x80000000)
            self.assertTrue(machine.cf)
            # CL count form, masked to 5 bits for r32.
            machine = run(module, "d3c0", rax=0x80000000, rcx=33)
            self.assertEqual(machine.regs[0], 0x00000001)
            # Byte form merges into the low byte only.
            machine = run(module, "d2c0", rax=0xDEADBEEF00000081, rcx=1)
            self.assertEqual(machine.regs[0], 0xDEADBEEF00000003)
            self.assertTrue(machine.cf)
            # Immediate count form.
            machine = run(module, "c1c005", rax=0xF8000000)
            self.assertEqual(machine.regs[0], 0x0000001F)
            # Count 0 leaves value and CF untouched.
            machine = run(module, "d3c8", rax=0x12345678, rcx=0, cf=True)
            self.assertEqual(machine.regs[0], 0x12345678)
            self.assertTrue(machine.cf)

    def test_execute_memory_operand(self):
        for module in MODULES:
            # rcr word ptr [rcx],1 = 66 d1 19 (gcc+objdump).
            mem = {0x4000: 0x01, 0x4001: 0x00}
            machine = run(module, "66d119", rcx=0x4000, cf=True, mem=mem)
            self.assertEqual(machine.memory.read(0x4000, 2), 0x8000)
            self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()
