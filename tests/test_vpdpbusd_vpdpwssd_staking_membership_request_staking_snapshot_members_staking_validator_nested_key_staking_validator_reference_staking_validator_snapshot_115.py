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


def pack(lanes, size):
    return sum((lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, lane in enumerate(lanes))

# VEX.128.66.0F38 50-53: op xmm0, xmm1, xmm2 (src1 in VEX.vvvv,
# dest xmm0 also the accumulator).  Verified with objdump
# (c4 e2 71 50 c2 etc.; W=1 is #UD, L=1 is the ymm form).
CASES = {'vpdpbusd': [196, 226, 113, 80, 194],
         'vpdpbusds': [196, 226, 113, 81, 194],
         'vpdpwssd': [196, 226, 113, 82, 194],
         'vpdpwssds': [196, 226, 113, 83, 194]}
# Extended: xmm8, xmm9, xmm10.
EXT = {op: [196, 66, 49, raw[3], 194] for op, raw in CASES.items()}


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
                    self.assertEqual(row.width, 16)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 10), 9))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                raw = CASES['vpdpbusd']
                # Memory source decodes as m operand.
                self.assertEqual(dec(mod, raw[:4] + [0]).b[0], "m")
                # L=1 (ymm), W=1 and pp!=01 are not this form.
                for bad in (raw[2] | 4, raw[2] | 128, raw[2] & ~3,
                            (raw[2] & ~3) | 2):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [raw[0], raw[1], bad] + raw[3:])
                # VEX map must be 0F38 (2), not 0F (1) or 0F3A (3).
                for badmap in (raw[1] & ~31 | 1, raw[1] & ~31 | 3):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [raw[0], badmap] + raw[2:])
                # Neighbouring opcode 0x54 is not vpdp*.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, raw[:3] + [84] + raw[4:])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpdpbusd: src1 unsigned bytes, src2 signed
                # bytes, added into dest dwords.
                # lane0: 10 + 1*2+3*(-4)+255*1+0*5 = 255
                # lane1: -7 + 2*(-1)+2*(-1)+2*(-1)+2*(-1) = -15
                # lane2: 0 + 255*(-128)*4 = -130560
                # lane3: 100 + 1*1*4 = 104
                m = run(mod, CASES['vpdpbusd'],
                        {0: pack([10, -7, 0, 100], 4),
                         1: pack([1, 3, 255, 0, 2, 2, 2, 2]
                                 + [255] * 4 + [1] * 4, 1),
                         2: pack([2, -4, 1, 5, -1, -1, -1, -1]
                                 + [-128] * 4 + [1] * 4, 1)})
                self.assertEqual(m.xmm[0],
                                 pack([255, -15, -130560, 104], 4))
                # vpdpbusds saturates both ways; plain wraps.
                sat = {0: pack([(1 << 31) - 1, -(1 << 31), 5, 5], 4),
                       1: pack([255] * 8 + [1] * 8, 1),
                       2: pack([127] * 4 + [-128] * 4 + [1] * 8, 1)}
                m = run(mod, CASES['vpdpbusds'], dict(sat))
                self.assertEqual(m.xmm[0], pack(
                    [(1 << 31) - 1, -(1 << 31), 9, 9], 4))
                m = run(mod, CASES['vpdpbusd'], dict(sat))
                self.assertEqual(m.xmm[0], pack(
                    [(1 << 31) - 1 + 255 * 127 * 4 - (1 << 32),
                     -(1 << 31) - 255 * 128 * 4 + (1 << 32), 9, 9], 4))
                # vpdpwssd: signed word pairs.
                # lane0: 7 + 3*4 + (-5)*6 = -11
                # lane1: 0 + (-32768)*(-32768)*2 wraps to -2^31
                # lane2: -1 + 100*(-100) + 2*3 = -9995
                # lane3: 9 + 0 + 0 = 9
                m = run(mod, CASES['vpdpwssd'],
                        {0: pack([7, 0, -1, 9], 4),
                         1: pack([3, -5, -32768, -32768,
                                  100, 2, 0, 0], 2),
                         2: pack([4, 6, -32768, -32768,
                                  -100, 3, 5, 5], 2)})
                self.assertEqual(m.xmm[0],
                                 pack([-11, -(1 << 31), -9995, 9], 4))
                # vpdpwssds saturates: 2^31 clamps high,
                # -2^31-1 clamps low.
                m = run(mod, CASES['vpdpwssds'],
                        {0: pack([0, -100000, 3, 3], 4),
                         1: pack([-32768, -32768, -32768, -32768,
                                  1, 1, 1, 1], 2),
                         2: pack([-32768, -32768, 32767, 32767,
                                  2, 2, 2, 2], 2)})
                self.assertEqual(m.xmm[0], pack(
                    [(1 << 31) - 1, -(1 << 31), 7, 7], 4))
                # Memory source and extended registers execute;
                # dest == src1 reads the old accumulator.
                m = run(mod, CASES['vpdpbusd'][:4] + [0],
                        {0: pack([1, 1, 1, 1], 4),
                         1: pack([2] * 16, 1)}, {0: 0x1000},
                        {0x1000: pack([3] * 16, 1)})
                self.assertEqual(m.xmm[0], pack([25] * 4, 4))
                m = run(mod, EXT['vpdpwssd'],
                        {8: pack([1, 2, 3, 4], 4),
                         9: pack([1] * 8, 2),
                         10: pack([10] * 8, 2)})
                self.assertEqual(m.xmm[8], pack([21, 22, 23, 24], 4))

if __name__ == "__main__":
    unittest.main()
