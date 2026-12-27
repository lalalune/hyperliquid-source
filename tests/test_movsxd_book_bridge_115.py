import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import bridge_eth_event_wire_115  # noqa: E402

MODULES = (book_insert_ring_115, bridge_eth_event_wire_115)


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


class MovsxdTests(unittest.TestCase):
    def test_decode_widths(self):
        for module in MODULES:
            # gcc+objdump: movsxd eax,ecx = 63 c1, movsxd rax,ecx =
            # 48 63 c1, movsxd eax,[rcx] = 63 01. Plain 63 /r (no
            # REX.W) was undecodable; only the REX.W form decoded.
            row = decode(module, "63c1")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("movsxd", 2, 4, ("r", 0), ("r", 1)))
            row = decode(module, "4863c1")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("movsxd", 3, 8, ("r", 0), ("r", 1)))
            row = decode(module, "6301")
            self.assertEqual((row.op, row.size, row.width), ("movsxd", 2, 4))
            self.assertEqual(row.a, ("r", 0))
            self.assertEqual(row.b[0], "m")
            row = decode(module, "6663c1")
            self.assertEqual((row.op, row.size, row.width), ("movsxd", 3, 2))

    def test_execute_r32_zero_extends(self):
        for module in MODULES:
            # 32-bit destination: upper half of rax is cleared, the
            # 32-bit source is copied unchanged (no sign extension).
            machine = run(module, "63c1", rax=0xDEADBEEF00000000,
                          rcx=0xFFFFFFFF80000001)
            self.assertEqual(machine.regs[0], 0x80000001)
            machine = run(module, "63c1", rax=0xDEADBEEF00000000,
                          rcx=0x000000007FFFFFFF)
            self.assertEqual(machine.regs[0], 0x7FFFFFFF)

    def test_execute_r64_sign_extends_and_memory(self):
        for module in MODULES:
            # REX.W form still sign-extends the 32-bit source.
            machine = run(module, "4863c1", rcx=0x80000001)
            self.assertEqual(machine.regs[0], 0xFFFFFFFF80000001)
            machine = run(module, "4863c1", rcx=0x7FFFFFFF)
            self.assertEqual(machine.regs[0], 0x7FFFFFFF)
            # Memory source, 32-bit destination.
            mem = {0x4000 + i: b for i, b in
                   enumerate((0x01, 0x00, 0x00, 0x80))}
            machine = run(module, "6301", rax=0xDEADBEEF00000000,
                          rcx=0x4000, mem=mem)
            self.assertEqual(machine.regs[0], 0x80000001)


if __name__ == "__main__":
    unittest.main()
