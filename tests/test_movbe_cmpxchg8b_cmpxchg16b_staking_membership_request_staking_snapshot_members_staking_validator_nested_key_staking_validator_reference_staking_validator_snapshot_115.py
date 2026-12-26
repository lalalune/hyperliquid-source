import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class MovbeTests(unittest.TestCase):
    def test_decode(self):
        cases = {"movbe_load": [0x0F, 0x38, 0xF0, 0x06],
                 "movbe_store": [0x0F, 0x38, 0xF1, 0x0E],
                 "cmpxchg8b": [0x0F, 0xC7, 0x0E],
                 "cmpxchg16b": [0x48, 0x0F, 0xC7, 0x0E]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0x38, 0xF0, 0x06], {},
                        regs={6: 0x4000})
                m.memory.write(0x4000, 4, 0x04030201)
                m.step(dec(mod, [0x0F, 0x38, 0xF0, 0x06]))
                self.assertEqual(m.regs[0], 0x01020304)
                m.regs[1] = 0xAABBCCDD
                m.step(dec(mod, [0x0F, 0x38, 0xF1, 0x0E]))
                self.assertEqual(m.memory.read(0x4000, 4), 0xDDCCBBAA)
                # cmpxchg8b match: EDX:EAX == m64, store ECX:EBX
                m.memory.write(0x4000, 8, 0x2222222211111111)
                m.regs[0], m.regs[2] = 0x11111111, 0x22222222
                m.regs[1], m.regs[3] = 0x33333333, 0x44444444
                m.step(dec(mod, [0x0F, 0xC7, 0x0E]))
                self.assertTrue(m.zf)
                self.assertEqual(m.memory.read(0x4000, 8),
                                 0x3333333344444444)
                # mismatch loads EDX:EAX and clears ZF
                m.step(dec(mod, [0x0F, 0xC7, 0x0E]))
                self.assertFalse(m.zf)
                self.assertEqual((m.regs[2], m.regs[0]),
                                 (0x33333333, 0x44444444))
                # cmpxchg16b
                m.memory.write(0x4000, 16,
                               0x22222222222222221111111111111111)
                m.regs[0] = 0x1111111111111111
                m.regs[2] = 0x2222222222222222
                m.regs[1] = 0x3333333333333333
                m.regs[3] = 0x4444444444444444
                m.step(dec(mod, [0x48, 0x0F, 0xC7, 0x0E]))
                self.assertTrue(m.zf)
                self.assertEqual(m.memory.read(0x4000, 16),
                                 0x33333333333333334444444444444444)

    def test_register_operand_rejected(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x0F, 0x38, 0xF0, 0xC1])

if __name__ == "__main__":
    unittest.main()
