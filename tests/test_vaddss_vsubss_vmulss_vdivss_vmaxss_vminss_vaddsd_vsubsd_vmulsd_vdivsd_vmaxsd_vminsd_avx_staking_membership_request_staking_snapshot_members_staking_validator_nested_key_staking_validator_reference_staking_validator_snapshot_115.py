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


# dest xmm0, first source xmm1 (vvvv), second source xmm2;
# encodings verified with as/objdump (c5 f2 58 c2 vaddss,
# c5 f3 58 c2 vaddsd, c4 41 32 5e c2 vdivss xmm8,xmm9,xmm10,
# c4 41 33 5e c2 vdivsd xmm8,xmm9,xmm10)
CASES = {'vaddss': [0xC5, 0xF2, 0x58, 0xC2], 'vsubss': [0xC5, 0xF2, 0x5C, 0xC2],
         'vmulss': [0xC5, 0xF2, 0x59, 0xC2], 'vdivss': [0xC5, 0xF2, 0x5E, 0xC2],
         'vmaxss': [0xC5, 0xF2, 0x5F, 0xC2], 'vminss': [0xC5, 0xF2, 0x5D, 0xC2],
         'vaddsd': [0xC5, 0xF3, 0x58, 0xC2], 'vsubsd': [0xC5, 0xF3, 0x5C, 0xC2],
         'vmulsd': [0xC5, 0xF3, 0x59, 0xC2], 'vdivsd': [0xC5, 0xF3, 0x5E, 0xC2],
         'vmaxsd': [0xC5, 0xF3, 0x5F, 0xC2], 'vminsd': [0xC5, 0xF3, 0x5D, 0xC2]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.width, 4 if op.endswith("ss") else 8)
                    # three-byte VEX (map 1): xmm8, xmm9, xmm10
                    pp = raw[1] & 3
                    row = dec(mod, [0xC4, 0x41, 0x30 | pp, raw[2], 0xC2])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    # memory second source decodes as memory operand
                    row = dec(mod, raw[:3] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.cc, 1)

    def test_execute(self):
        full = (1 << 128) - 1
        expect = {'add': 9.0, 'sub': 3.0, 'mul': 18.0,
                  'div': 2.0, 'max': 6.0, 'min': 3.0}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # ss: 6.0 op 3.0, upper bits copied from src1
                upper = 0xA5A5A5A55A5A5A5A12345678 << 32
                first = f32(6.0) | upper
                for op, raw in CASES.items():
                    if not op.endswith("ss"):
                        continue
                    m = run(mod, raw, {0: full, 1: first, 2: f32(3.0)})
                    self.assertEqual(
                        m.xmm[0], upper | f32(expect[op[1:4]]), op)
                # sd: 6.0 op 3.0, upper qword copied from src1
                upper = 0xDEADBEEFCAFEBABE << 64
                first = f64(6.0) | upper
                for op, raw in CASES.items():
                    if not op.endswith("sd"):
                        continue
                    m = run(mod, raw, {0: full, 1: first, 2: f64(3.0)})
                    self.assertEqual(
                        m.xmm[0], upper | f64(expect[op[1:4]]), op)
                # NaN: first NaN operand wins and is quieted
                m = run(mod, CASES["vaddss"],
                        {0: full, 1: 0x7F800001 | upper, 2: f32(1.0)})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001)
                m = run(mod, CASES["vaddsd"],
                        {0: full, 1: f64(1.0) | upper,
                         2: 0x7FF0000000000001})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1),
                                 0x7FF8000000000001)
                # max with NaN first source returns second operand
                m = run(mod, CASES["vmaxss"],
                        {0: full, 1: 0x7FC00000, 2: f32(2.0)})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, f32(2.0))
                # min of +0 and -0 returns the second operand
                m = run(mod, CASES["vminsd"],
                        {0: full, 1: 0, 2: 1 << 63})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1), 1 << 63)
                # memory second source: vmulss xmm0, xmm1, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                upper = 0x111111112222222233333333 << 32
                machine.xmm[1] = f32(6.0) | upper
                machine.memory.write(0, 4, f32(3.0))
                machine.step(dec(mod, [0xC5, 0xF2, 0x59, 0x00]))
                self.assertEqual(machine.xmm[0], upper | f32(18.0))
                # extended registers: vdivsd xmm8, xmm9, xmm10
                upper = 0xDEADBEEFCAFEBABE << 64
                m = run(mod, [0xC4, 0x41, 0x33, 0x5E, 0xC2],
                        {8: full, 9: f64(6.0) | upper, 10: f64(3.0)})
                self.assertEqual(m.xmm[8], upper | f64(2.0))

if __name__ == "__main__":
    unittest.main()
