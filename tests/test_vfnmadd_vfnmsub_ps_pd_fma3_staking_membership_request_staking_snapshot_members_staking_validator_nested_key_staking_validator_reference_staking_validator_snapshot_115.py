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


# dest xmm0, vvvv xmm1, third operand xmm2 (as/objdump verified:
# c4 e2 71 9c/ac/bc/9e/ae/be c2 ps, c4 e2 f1 9c/ac/bc/9e/ae/be c2 pd)
CASES = {'vfnmadd132ps': [0xC4, 0xE2, 0x71, 0x9C, 0xC2],
         'vfnmadd213ps': [0xC4, 0xE2, 0x71, 0xAC, 0xC2],
         'vfnmadd231ps': [0xC4, 0xE2, 0x71, 0xBC, 0xC2],
         'vfnmsub132ps': [0xC4, 0xE2, 0x71, 0x9E, 0xC2],
         'vfnmsub213ps': [0xC4, 0xE2, 0x71, 0xAE, 0xC2],
         'vfnmsub231ps': [0xC4, 0xE2, 0x71, 0xBE, 0xC2],
         'vfnmadd132pd': [0xC4, 0xE2, 0xF1, 0x9C, 0xC2],
         'vfnmadd213pd': [0xC4, 0xE2, 0xF1, 0xAC, 0xC2],
         'vfnmadd231pd': [0xC4, 0xE2, 0xF1, 0xBC, 0xC2],
         'vfnmsub132pd': [0xC4, 0xE2, 0xF1, 0x9E, 0xC2],
         'vfnmsub213pd': [0xC4, 0xE2, 0xF1, 0xAE, 0xC2],
         'vfnmsub231pd': [0xC4, 0xE2, 0xF1, 0xBE, 0xC2]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


def pack64(values):
    return sum(f64(v) << (64 * i) for i, v in enumerate(values))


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
                    # extended registers: xmm8, xmm9 (vvvv), xmm10
                    raw_ext = [0xC4, 0x42, raw[2] & 0x80 | 0x31, raw[3], 0xC2]
                    row = dec(mod, raw_ext)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    # memory third operand decodes as memory
                    row = dec(mod, raw[:4] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.cc, 1)

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # ps: dest [2,3,4,5], src2 [10,20,30,40],
                # src3 [0.5,2,0.25,1]; product is negated,
                # addend added (vfnmadd) or subtracted (vfnmsub)
                dest = pack32([2.0, 3.0, 4.0, 5.0])
                src2 = pack32([10.0, 20.0, 30.0, 40.0])
                src3 = pack32([0.5, 2.0, 0.25, 1.0])
                expect_ps = {
                    # -(dest*src3) + src2
                    'vfnmadd132ps': [9.0, 14.0, 29.0, 35.0],
                    # -(src2*dest) + src3
                    'vfnmadd213ps': [-19.5, -58.0, -119.75, -199.0],
                    # -(src2*src3) + dest
                    'vfnmadd231ps': [-3.0, -37.0, -3.5, -35.0],
                    # -(dest*src3) - src2
                    'vfnmsub132ps': [-11.0, -26.0, -31.0, -45.0],
                    # -(src2*dest) - src3
                    'vfnmsub213ps': [-20.5, -62.0, -120.25, -201.0],
                    # -(src2*src3) - dest
                    'vfnmsub231ps': [-7.0, -43.0, -11.5, -45.0],
                }
                for op, lanes in expect_ps.items():
                    m = run(mod, CASES[op], {0: dest, 1: src2, 2: src3})
                    self.assertEqual(m.xmm[0], pack32(lanes), op)
                # pd: dest [2,3], src2 [10,20], src3 [0.5,2]
                dest = pack64([2.0, 3.0])
                src2 = pack64([10.0, 20.0])
                src3 = pack64([0.5, 2.0])
                expect_pd = {
                    'vfnmadd132pd': [9.0, 14.0],
                    'vfnmadd213pd': [-19.5, -58.0],
                    'vfnmadd231pd': [-3.0, -37.0],
                    'vfnmsub132pd': [-11.0, -26.0],
                    'vfnmsub213pd': [-20.5, -62.0],
                    'vfnmsub231pd': [-7.0, -43.0],
                }
                for op, lanes in expect_pd.items():
                    m = run(mod, CASES[op], {0: dest, 1: src2, 2: src3})
                    self.assertEqual(m.xmm[0], pack64(lanes), op)
                # memory third operand: vfnmsub231pd xmm0,
                # xmm1, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[0] = dest
                machine.xmm[1] = src2
                machine.memory.write(0, 16, src3)
                machine.step(dec(mod, [0xC4, 0xE2, 0xF1, 0xBE, 0x00]))
                self.assertEqual(machine.xmm[0], pack64([-7.0, -43.0]))
                # extended registers execute: vfnmadd132ps
                # xmm8, xmm9, xmm10
                m = run(mod, [0xC4, 0x42, 0x31, 0x9C, 0xC2],
                        {8: pack32([2.0, 3.0, 4.0, 5.0]),
                         9: pack32([10.0, 20.0, 30.0, 40.0]),
                         10: pack32([0.5, 2.0, 0.25, 1.0])})
                self.assertEqual(m.xmm[8],
                                 pack32([9.0, 14.0, 29.0, 35.0]))

if __name__ == "__main__":
    unittest.main()
