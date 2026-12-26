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


class Bmi1Tests(unittest.TestCase):
    def test_decode_and_execute(self):
        # andn eax, ebx, ecx / bextr eax, ebx, ecx /
        # blsi eax, ebx / blsmsk eax, ebx / blsr eax, ebx
        cases = {"andn": [0xC4, 0xE2, 0x70, 0xF2, 0xC3],
                 "bextr": [0xC4, 0xE2, 0x70, 0xF7, 0xC3],
                 "blsi": [0xC4, 0xE2, 0x78, 0xF3, 0xDB],
                 "blsmsk": [0xC4, 0xE2, 0x78, 0xF3, 0xD3],
                 "blsr": [0xC4, 0xE2, 0x78, 0xF3, 0xCB]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # andn eax, ebx, ecx = ~ecx & ebx
                m = run(mod, cases["andn"], {},
                        regs={3: 0xFF00, 1: 0x0FF0})
                self.assertEqual(m.regs[0], 0xF000)
                self.assertFalse(m.cf)
                # bextr eax, ebx, ecx: start 4, length 8
                m.regs[3] = 0x12345678
                m.regs[1] = (8 << 8) | 4
                m.step(dec(mod, cases["bextr"]))
                self.assertEqual(m.regs[0], 0x67)
                # blsi / blsmsk / blsr on ebx = 0x50
                m.regs[3] = 0x50
                m.step(dec(mod, cases["blsi"]))
                self.assertEqual(m.regs[0], 0x10)
                self.assertTrue(m.cf)
                m.step(dec(mod, cases["blsmsk"]))
                self.assertEqual(m.regs[0], 0x1F)
                self.assertFalse(m.cf)
                m.step(dec(mod, cases["blsr"]))
                self.assertEqual(m.regs[0], 0x40)
                self.assertFalse(m.cf)
                # zero source: blsr sets CF and ZF
                m.regs[3] = 0
                m.step(dec(mod, cases["blsr"]))
                self.assertEqual(m.regs[0], 0)
                self.assertTrue(m.cf)
                self.assertTrue(m.zf)

if __name__ == "__main__":
    unittest.main()
