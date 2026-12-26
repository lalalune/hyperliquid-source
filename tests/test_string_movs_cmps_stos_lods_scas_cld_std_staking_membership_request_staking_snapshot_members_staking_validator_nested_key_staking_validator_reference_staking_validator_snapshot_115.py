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


def run2(mod, raw, regs=None, mem=None, df=False):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    machine.df = df
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, data in (mem or {}).items():
        for i, b in enumerate(data):
            machine.memory.mem[addr + i] = b
    machine.step(dec(mod, raw))
    return machine

class StringTests(unittest.TestCase):
    def test_decode(self):
        cases = {"movs": [0xA4], "cmps": [0xA6], "stos": [0xAA],
                 "lods": [0xAC], "scas": [0xAE], "cld": [0xFC],
                 "std": [0xFD]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_rep_movsb_and_stosd(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run2(mod, [0xF3, 0xA4],
                         regs={1: 3, 6: 0x1000, 7: 0x2000},
                         mem={0x1000: b"abc"})
                self.assertEqual(m.memory.bytes_at(0x2000, 3), b"abc")
                self.assertEqual((m.regs[1], m.regs[6], m.regs[7]),
                                 (0, 0x1003, 0x2003))
                m = run2(mod, [0xF3, 0xAB],
                         regs={0: 0xDEADBEEF, 1: 2, 7: 0x2000})
                self.assertEqual(m.memory.read(0x2000, 4), 0xDEADBEEF)
                self.assertEqual(m.memory.read(0x2004, 4), 0xDEADBEEF)
                self.assertEqual(m.regs[7], 0x2008)

    def test_lods_scas_cmps_and_direction(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run2(mod, [0xAC], regs={6: 0x1000},
                         mem={0x1000: b"Z"})
                self.assertEqual(m.regs[0] & 0xFF, 0x5A)
                self.assertEqual(m.regs[6], 0x1001)
                # repe scasb stops at the matching byte
                m = run2(mod, [0xF2, 0xAE],
                         regs={0: 0x63, 1: 5, 7: 0x2000},
                         mem={0x2000: b"abcde"})
                self.assertTrue(m.zf)
                self.assertEqual(m.regs[7], 0x2003)
                self.assertEqual(m.regs[1], 2)
                # cmpsb equal sets ZF, unequal clears it
                m = run2(mod, [0xA6], regs={6: 0x1000, 7: 0x2000},
                         mem={0x1000: b"a", 0x2000: b"a"})
                self.assertTrue(m.zf)
                m = run2(mod, [0xA6], regs={6: 0x1000, 7: 0x2000},
                         mem={0x1000: b"a", 0x2000: b"b"})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)
                # std then movsb walks backwards; cld clears DF
                m = run2(mod, [0xFD])
                self.assertTrue(m.df)
                m = run2(mod, [0xA4], regs={6: 0x1002, 7: 0x2002},
                         mem={0x1002: b"c"}, df=True)
                self.assertEqual(m.memory.bytes_at(0x2002, 1), b"c")
                self.assertEqual((m.regs[6], m.regs[7]),
                                 (0x1001, 0x2001))
                m = run2(mod, [0xFC], df=True)
                self.assertFalse(m.df)
                # rep with RCX=0 touches nothing
                m = run2(mod, [0xF3, 0xA4],
                         regs={1: 0, 6: 0x1000, 7: 0x2000},
                         mem={0x1000: b"a"})
                self.assertEqual(m.memory.bytes_at(0x2000, 1),
                                 bytes(1))
                self.assertEqual((m.regs[6], m.regs[7]),
                                 (0x1000, 0x2000))

if __name__ == "__main__":
    unittest.main()
