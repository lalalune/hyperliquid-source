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


# VEX.128.66.0F3A 60-63, dest xmm1, source xmm2, imm8 last byte
CASES = {'vpcmpestrm': [0xC4, 0xE3, 0x79, 0x60, 0xCA, 0x08],
         'vpcmpestri': [0xC4, 0xE3, 0x79, 0x61, 0xCA, 0x0C],
         'vpcmpistrm': [0xC4, 0xE3, 0x79, 0x62, 0xCA, 0x04],
         'vpcmpistri': [0xC4, 0xE3, 0x79, 0x63, 0xCA, 0x00]}


def packed(data):
    return int.from_bytes(data.ljust(16, b"\x00")[:16], "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.target, raw[5])
                    # extended registers xmm9/xmm10 (R/B inverted)
                    row = dec(mod, [0xC4, 0x43, 0x79, raw[3], 0xCA, raw[5]])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 9))
                    self.assertEqual(row.b, ("x", 10))
                    # memory second source [rax]
                    row = dec(mod, raw[:4] + [0x08, raw[5]])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpcmpistri equal-any: first src byte in dest set
                m = run(mod, CASES["vpcmpistri"],
                        {1: packed(b"abc"), 2: packed(b"xby")})
                self.assertEqual(m.regs[1], 1)
                self.assertTrue(m.cf)
                self.assertTrue(m.zf)
                self.assertTrue(m.sf)
                self.assertFalse(m.of)
                self.assertFalse(m.af)
                self.assertFalse(m.pf)
                # no match: ECX = element count, CF clear
                m = run(mod, CASES["vpcmpistri"],
                        {1: packed(b"abc"), 2: packed(b"xyz")})
                self.assertEqual(m.regs[1], 16)
                self.assertFalse(m.cf)
                # most-significant index (imm8[6])
                raw = CASES["vpcmpistri"][:5] + [0x40]
                m = run(mod, raw, {1: packed(b"abc"), 2: packed(b"babc")})
                self.assertEqual(m.regs[1], 3)
                # masked negative polarity flips valid src bits only
                raw = CASES["vpcmpistri"][:5] + [0x30]
                m = run(mod, raw, {1: packed(b"abc"), 2: packed(b"xbyz")})
                self.assertEqual(m.regs[1], 0)
                self.assertTrue(m.of)
                # word elements (imm8[0]): src word 2 matches dest
                raw = CASES["vpcmpistri"][:5] + [0x01]
                dst = 1 | 2 << 16
                src = 9 | 2 << 16
                m = run(mod, raw, {1: dst, 2: src})
                self.assertEqual(m.regs[1], 1)
                # vpcmpestri equal-ordered substring search
                m = run(mod, CASES["vpcmpestri"],
                        {1: packed(b"needle"), 2: packed(b"hay needle here!")},
                        regs={0: 6, 2: 16})
                self.assertEqual(m.regs[1], 4)
                self.assertTrue(m.cf)
                self.assertFalse(m.zf)
                self.assertTrue(m.sf)
                # explicit lengths are absolute values capped at 16
                m = run(mod, CASES["vpcmpestri"],
                        {1: packed(b"needle"), 2: packed(b"hay needle here!")},
                        regs={0: (1 << 32) - 6, 2: 99})
                self.assertEqual(m.regs[1], 4)
                # vpcmpistrm ranges: src bytes in [a-c] or [x-z]
                m = run(mod, CASES["vpcmpistrm"],
                        {0: (1 << 128) - 1, 1: packed(b"acxz"),
                         2: packed(b"byd")})
                self.assertEqual(m.xmm[0], 0b011)
                self.assertTrue(m.of)
                # vpcmpestrm equal-each bit mask, then byte mask
                m = run(mod, CASES["vpcmpestrm"],
                        {1: packed(b"abcd"), 2: packed(b"abxd")},
                        regs={0: 4, 2: 4})
                self.assertEqual(m.xmm[0], 0xFFFB)  # equal lanes + both-invalid lanes
                raw = CASES["vpcmpestrm"][:5] + [0x48]
                m = run(mod, raw, {1: packed(b"abcd"), 2: packed(b"abxd")},
                        regs={0: 4, 2: 4})
                self.assertEqual(m.xmm[0], (1 << 128) - 1 ^ 0xFF0000)
                # memory second source: vpcmpistri xmm1, [rax], 0
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = packed(b"abc")
                machine.memory.write(0, 16, packed(b"xby"))
                machine.step(dec(mod, [0xC4, 0xE3, 0x79, 0x63, 0x08, 0x00]))
                self.assertEqual(machine.regs[1], 1)
                # extended registers execute
                m = run(mod, [0xC4, 0x43, 0x79, 0x63, 0xCA, 0x00],
                        {9: packed(b"abc"), 10: packed(b"xby")})
                self.assertEqual(m.regs[1], 1)

if __name__ == "__main__":
    unittest.main()
