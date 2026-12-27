import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402

MODULES = (action_wire_nonce_admission_115, action_wire_signing_digest_115)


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
    machine.cf = False
    machine.memory = StubMemory()
    for addr, byte in (mem or {}).items():
        machine.memory.data[addr] = byte
    machine.step(decode(module, hex_bytes))
    return machine


class BtrBtcTests(unittest.TestCase):
    def test_decode_bit_test_family(self):
        for module in MODULES:
            # gcc+objdump: bt rax,rcx = 48 0f a3 c8, btr rax,rcx =
            # 48 0f b3 c8, btc rax,rcx = 48 0f bb c8, bts rax,rcx =
            # 48 0f ab c8. 0F A3 is BT (not BTR); 0F B3/BB were
            # undecodable and 0F A3 was mislabelled "btr".
            for hex_bytes, op in (("480fa3c8", "bt"), ("480fabc8", "btsr"),
                                  ("480fb3c8", "btr"), ("480fbbc8", "btc")):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                                 (op, 4, 8, ("r", 0), ("r", 1)))
            for hex_bytes, op in (("0fa301", "bt"), ("0fb301", "btr"),
                                  ("0fbb01", "btc")):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width), (op, 3, 4))
                self.assertEqual(row.a[0], "m")
                self.assertEqual(row.b, ("r", 0))

    def test_execute_register_forms(self):
        for module in MODULES:
            # BT only reports the bit in CF; it must not clear it.
            machine = run(module, "480fa3c8", rax=0b1010, rcx=3)
            self.assertTrue(machine.cf)
            self.assertEqual(machine.regs[0], 0b1010)
            # BTR reports then clears; BTC reports then toggles.
            machine = run(module, "480fb3c8", rax=0b1010, rcx=3)
            self.assertTrue(machine.cf)
            self.assertEqual(machine.regs[0], 0b0010)
            machine = run(module, "480fb3c8", rax=0b1010, rcx=2)
            self.assertFalse(machine.cf)
            self.assertEqual(machine.regs[0], 0b1010)
            machine = run(module, "480fbbc8", rax=0b1010, rcx=2)
            self.assertFalse(machine.cf)
            self.assertEqual(machine.regs[0], 0b1110)
            machine = run(module, "480fbbc8", rax=0b1010, rcx=1)
            self.assertTrue(machine.cf)
            self.assertEqual(machine.regs[0], 0b1000)

    def test_execute_memory_forms(self):
        for module in MODULES:
            # btr [rax],rcx with a signed bit offset of 10 touches
            # byte base+1, bit 2; bt [rax],rcx leaves memory alone.
            machine = run(module, "480fb308", rax=0x4000, rcx=10,
                          mem={0x4001: 0xFF})
            self.assertTrue(machine.cf)
            self.assertEqual(machine.memory.data[0x4001], 0xFB)
            machine = run(module, "480fa308", rax=0x4000, rcx=10,
                          mem={0x4001: 0xFF})
            self.assertTrue(machine.cf)
            self.assertEqual(machine.memory.data[0x4001], 0xFF)
            machine = run(module, "480fbb08", rax=0x4000, rcx=10,
                          mem={0x4001: 0x00})
            self.assertFalse(machine.cf)
            self.assertEqual(machine.memory.data[0x4001], 0x04)


if __name__ == "__main__":
    unittest.main()
