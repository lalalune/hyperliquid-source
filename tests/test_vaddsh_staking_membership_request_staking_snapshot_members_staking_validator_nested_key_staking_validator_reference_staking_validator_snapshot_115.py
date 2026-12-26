import pathlib
import struct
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


def run(mod, raw, xmm, regs=None, mem=None):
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
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# Arithmetic: dest xmm1, first source xmm2, second xmm3.
# Compare: first operand xmm1, second xmm3.
CASES = {'vaddsh': [0x62, 0xF5, 0x6E, 0x08, 0x58, 0xCB],
         'vsubsh': [0x62, 0xF5, 0x6E, 0x08, 0x5C, 0xCB],
         'vmulsh': [0x62, 0xF5, 0x6E, 0x08, 0x59, 0xCB],
         'vdivsh': [0x62, 0xF5, 0x6E, 0x08, 0x5E, 0xCB],
         'vminsh': [0x62, 0xF5, 0x6E, 0x08, 0x5D, 0xCB],
         'vmaxsh': [0x62, 0xF5, 0x6E, 0x08, 0x5F, 0xCB],
         'vsqrtsh': [0x62, 0xF5, 0x6E, 0x08, 0x51, 0xCB],
         'vcomish': [0x62, 0xF5, 0x7C, 0x08, 0x2F, 0xCB],
         'vucomish': [0x62, 0xF5, 0x7C, 0x08, 0x2E, 0xCB]}


def h(value):
    return struct.unpack("<H", struct.pack("<e", value))[0]


def lowh(value):
    return struct.unpack("<e", struct.pack("<H", value & 0xFFFF))[0]


class ScalarFp16Tests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.size, 6)
                    if op in ("vcomish", "vucomish"):
                        self.assertIsNone(row.cc)
                    else:
                        self.assertEqual(row.cc, 2)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended: vaddsh xmm9, xmm10, xmm11.
                row = dec(mod, [0x62, 0x55, 0x2E, 0x08, 0x58, 0xCB])
                self.assertEqual((row.a, row.cc, row.b),
                                 (("x", 9), 10, ("x", 11)))
                # Memory second source, disp8 scaled by 2.
                row = dec(mod, [0x62, 0xF5, 0x6E, 0x08, 0x51, 0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 2, False))
                row = dec(mod, [0x62, 0xF5, 0x7C, 0x08, 0x2F, 0x48, 0x02])
                self.assertEqual(row.b, ("m", 0, None, 1, 4, False))
                # Masked, zeroing, broadcast, rounding L'L,
                # W=1, U=0, wrong pp, wrong map, compare with
                # vvvv not reserved, high dest, high first src.
                for raw in ([0x62, 0xF5, 0x6E, 0x09, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x88, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x18, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x28, 0x58, 0xCB],
                            [0x62, 0xF5, 0xEE, 0x08, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6A, 0x08, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6D, 0x08, 0x58, 0xCB],
                            [0x62, 0xF6, 0x6E, 0x08, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6C, 0x08, 0x2F, 0xCB],
                            [0x62, 0xE5, 0x6E, 0x08, 0x58, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x00, 0x58, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        upper = 0xABCD << 112
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Bits 127:16 merge from the first source.
                m = run(mod, CASES['vaddsh'],
                        {2: upper | h(1.5), 3: h(2.25)})
                self.assertEqual(lowh(m.xmm[1]), 3.75)
                self.assertEqual(m.xmm[1] & ~0xFFFF, upper)
                m = run(mod, CASES['vsubsh'], {2: h(1.5), 3: h(2.25)})
                self.assertEqual(lowh(m.xmm[1]), -0.75)
                m = run(mod, CASES['vmulsh'], {2: h(1.5), 3: h(-4.0)})
                self.assertEqual(lowh(m.xmm[1]), -6.0)
                m = run(mod, CASES['vdivsh'], {2: h(7.0), 3: h(2.0)})
                self.assertEqual(lowh(m.xmm[1]), 3.5)
                m = run(mod, CASES['vdivsh'], {2: h(1.0), 3: h(0.0)})
                self.assertEqual(lowh(m.xmm[1]), inf)
                m = run(mod, CASES['vdivsh'], {2: h(0.0), 3: h(0.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFE00)
                m = run(mod, CASES['vaddsh'], {2: h(inf), 3: h(-inf)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFE00)
                m = run(mod, CASES['vmulsh'], {2: h(65504.0), 3: h(2.0)})
                self.assertEqual(lowh(m.xmm[1]), inf)
                # SNaN quieted, payload preserved.
                m = run(mod, CASES['vaddsh'], {2: 0x7D00, 3: h(1.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x7F00)
                m = run(mod, CASES['vminsh'], {2: h(2.0), 3: h(3.0)})
                self.assertEqual(lowh(m.xmm[1]), 2.0)
                m = run(mod, CASES['vmaxsh'], {2: h(2.0), 3: h(3.0)})
                self.assertEqual(lowh(m.xmm[1]), 3.0)
                # Unordered min/max return the second operand.
                m = run(mod, CASES['vmaxsh'], {2: 0x7E00, 3: h(3.0)})
                self.assertEqual(lowh(m.xmm[1]), 3.0)
                m = run(mod, CASES['vsqrtsh'],
                        {2: upper | h(99.0), 3: h(9.0)})
                self.assertEqual(lowh(m.xmm[1]), 3.0)
                self.assertEqual(m.xmm[1] & ~0xFFFF, upper)
                m = run(mod, CASES['vsqrtsh'], {2: 0, 3: h(-1.0)})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFE00)
                m = run(mod, CASES['vsqrtsh'], {2: 0, 3: 0x8000})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x8000)
                # Memory second source at [rax+2].
                m = run(mod, [0x62, 0xF5, 0x6E, 0x08, 0x51, 0x48, 0x01],
                        {2: upper}, {0: 0x1000}, {0x1002: h(16.0)})
                self.assertEqual(lowh(m.xmm[1]), 4.0)
                # Compare flags: greater, less, equal, unordered.
                for op in ('vcomish', 'vucomish'):
                    m = run(mod, CASES[op], {1: h(3.0), 3: h(2.0)})
                    self.assertFalse(m.cf or m.zf or m.pf or m.of
                                     or m.sf or m.af)
                    m = run(mod, CASES[op], {1: h(2.0), 3: h(3.0)})
                    self.assertTrue(m.cf)
                    self.assertFalse(m.zf or m.pf)
                    m = run(mod, CASES[op], {1: h(2.0), 3: h(2.0)})
                    self.assertTrue(m.zf)
                    self.assertFalse(m.cf or m.pf)
                    m = run(mod, CASES[op], {1: 0x7E00, 3: h(2.0)})
                    self.assertTrue(m.cf and m.zf and m.pf)
                    self.assertFalse(m.of or m.sf or m.af)

if __name__ == "__main__":
    unittest.main()
