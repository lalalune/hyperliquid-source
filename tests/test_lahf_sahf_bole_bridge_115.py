import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import bridge_eth_event_wire_115  # noqa: E402

MODULES = (bole_rate115, bridge_eth_event_wire_115)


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


def run(module, hex_bytes, rax=0, sf=False, zf=False, pf=False, cf=False,
        of=False):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = rax
    machine.xmm = [0] * 16
    machine.cf, machine.zf, machine.sf = cf, zf, sf
    machine.of, machine.pf = of, pf
    machine.memory = StubMemory()
    machine.step(decode(module, hex_bytes))
    return machine


class LahfSahfTests(unittest.TestCase):
    def test_decode_forms(self):
        for module in MODULES:
            # gcc+objdump: lahf = 9f, sahf = 9e. Both were
            # undecodable before, unlike sibling const_name_flow /
            # consensus interpreters which decode and execute them.
            # REX/66 prefixes do not change the AH operand.
            for hex_bytes, op, size in (("9f", "lahf", 1), ("9e", "sahf", 1),
                                        ("669f", "lahf", 2),
                                        ("489e", "sahf", 2)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width),
                                 (op, size, 1), hex_bytes)

    def test_execute_lahf(self):
        for module in MODULES:
            # AH = SF:ZF:0:AF:0:PF:1:CF; only AH changes.
            machine = run(module, "9f", rax=0xDEADBEEF00000042,
                          sf=True, zf=False, pf=True, cf=True)
            self.assertEqual(machine.regs[0], 0xDEADBEEF00008742)
            machine = run(module, "9f", rax=0x1234, zf=True)
            self.assertEqual(machine.regs[0], 0x4212 & 0xFF00 | 0x34)
            # PF undefined (None after mul/div) reads as 0, no crash.
            machine = run(module, "9f", rax=0, pf=None, cf=True)
            self.assertEqual(machine.regs[0], 0x0300)

    def test_execute_sahf(self):
        for module in MODULES:
            # SF/ZF/PF/CF load from AH bits 7/6/2/0; OF untouched,
            # RAX itself unchanged.
            machine = run(module, "9e", rax=0xC700, of=True)
            self.assertTrue(machine.sf)
            self.assertTrue(machine.zf)
            self.assertTrue(machine.pf)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            self.assertEqual(machine.regs[0], 0xC700)
            machine = run(module, "9e", rax=0x0200, sf=True, zf=True,
                          pf=True, cf=True)
            self.assertFalse(machine.sf)
            self.assertFalse(machine.zf)
            self.assertFalse(machine.pf)
            self.assertFalse(machine.cf)


if __name__ == "__main__":
    unittest.main()
