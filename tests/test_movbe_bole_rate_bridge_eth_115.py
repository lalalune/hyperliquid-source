import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import bridge_eth_event_wire_115  # noqa: E402

MODULES = (bole_rate115, bridge_eth_event_wire_115)
RAX, RBX = 0, 3
BASE = 0x8000


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self):
        self.data = bytearray(0x1000)

    def read(self, addr, count):
        at = addr & 0xFFF
        return int.from_bytes(self.data[at:at + count], "little")

    def write(self, addr, count, value):
        at = addr & 0xFFF
        self.data[at:at + count] = (value & ((1 << (8 * count)) - 1)).to_bytes(
            count, "little")


def run(module, hex_bytes, rax=0, seed=b""):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[RAX], machine.regs[RBX] = rax, BASE
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.memory.data[0:len(seed)] = seed
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(decode(module, hex_bytes))
    return machine


class MovbeTests(unittest.TestCase):
    def test_decode(self):
        for module in MODULES:
            row = decode(module, "0f38f003")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b[0]),
                             ("movbe", 4, 4, ("r", RAX), "m"))
            row = decode(module, "0f38f103")
            self.assertEqual((row.op, row.size, row.width, row.a[0], row.b),
                             ("movbe", 4, 4, "m", ("r", RAX)))
            self.assertEqual(decode(module, "660f38f003").width, 2)
            self.assertEqual(decode(module, "480f38f003").width, 8)
            # REX.W wins over 66h, as for MOV/BSWAP in these tools.
            self.assertEqual(decode(module, "66480f38f003").width, 8)
            # A register operand is #UD for MOVBE.
            with self.assertRaises(module.EvidenceError):
                decode(module, "0f38f0c3")
            # The F2 form is still CRC32, and siblings still decode.
            self.assertEqual(decode(module, "f20f38f103").op, "crc32")
            self.assertEqual(decode(module, "8b03").op, "mov")
            self.assertEqual(decode(module, "0fc8").op, "bswap")

    def test_load32_and_store32(self):
        for module in MODULES:
            machine = run(module, "0f38f003", rax=0xFFFFFFFFFFFFFFFF,
                          seed=bytes([1, 2, 3, 4]))
            self.assertEqual(machine.regs[RAX], 0x01020304)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)
            machine = run(module, "0f38f103", rax=0x01020304)
            self.assertEqual(
                bytes(machine.memory.data[0:4]),
                bytes([1, 2, 3, 4]))

    def test_load16_preserves_upper_and_load64(self):
        for module in MODULES:
            machine = run(module, "660f38f003", rax=0x1122334455667788,
                          seed=bytes([1, 2]))
            self.assertEqual(machine.regs[RAX], 0x1122334455660102)
            machine = run(module, "480f38f003",
                          seed=bytes([1, 2, 3, 4, 5, 6, 7, 8]))
            self.assertEqual(machine.regs[RAX], 0x0102030405060708)
            machine = run(module, "480f38f103", rax=0x0102030405060708)
            self.assertEqual(
                bytes(machine.memory.data[0:8]),
                bytes([1, 2, 3, 4, 5, 6, 7, 8]))


if __name__ == "__main__":
    unittest.main()
