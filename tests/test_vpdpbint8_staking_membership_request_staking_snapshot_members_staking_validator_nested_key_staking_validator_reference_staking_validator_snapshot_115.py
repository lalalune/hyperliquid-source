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


# dest/acc xmm1, SRC1 xmm2 (vvvv), SRC2 xmm3 (r/m)
CASES = {'vpdpbuud': [0xC4, 0xE2, 0x68, 0x50, 0xCB],
         'vpdpbuuds': [0xC4, 0xE2, 0x68, 0x51, 0xCB],
         'vpdpbsud': [0xC4, 0xE2, 0x6A, 0x50, 0xCB],
         'vpdpbsuds': [0xC4, 0xE2, 0x6A, 0x51, 0xCB],
         'vpdpbssd': [0xC4, 0xE2, 0x6B, 0x50, 0xCB],
         'vpdpbssds': [0xC4, 0xE2, 0x6B, 0x51, 0xCB]}


def pack_d(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & 0xFFFFFFFF) << (32 * i)
    return value


def pack_b(byts):
    value = 0
    for i, b in enumerate(byts):
        value |= (b & 0xFF) << (8 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 5)
                    # W=1 and L=1 (256-bit) are not these forms.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE2, raw[2] | 0x80,
                                  raw[3], 0xCB])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, [0xC4, 0xE2, raw[2] | 0x04,
                                  raw[3], 0xCB])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest (R) and r/m (B): xmm9, xmm11.
                row = dec(mod, [0xC4, 0x42, 0x6B, 0x50, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                # Memory SRC2: vpdpbssd xmm1, xmm2, [rax]
                row = dec(mod, [0xC4, 0xE2, 0x6B, 0x50, 0x08])
                self.assertEqual(row.op, "vpdpbssd")
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        # SRC1 bytes: lane0 1,2,3,4; lane1 -1,-2,3,4 (signed)
        # SRC2 bytes: lane0 10,20,30,40; lane1 5,6,7,8
        src1 = pack_b([1, 2, 3, 4, 0xFF, 0xFE, 3, 4] + [0] * 8)
        src2 = pack_b([10, 20, 30, 40, 5, 6, 7, 8] + [0] * 8)
        acc = pack_d([100, 1000, 7, -3])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # bssd: lane0 100+10+40+90+160=400
                # lane1 1000-5-12+21+32=1036
                m = run(mod, CASES["vpdpbssd"],
                        {1: acc, 2: src1, 3: src2})
                self.assertEqual(m.xmm[1],
                                 pack_d([400, 1036, 7, -3]))
                # bsud: SRC2 unsigned (same bytes here, all
                # positive), SRC1 signed: identical result.
                m = run(mod, CASES["vpdpbsud"],
                        {1: acc, 2: src1, 3: src2})
                self.assertEqual(m.xmm[1],
                                 pack_d([400, 1036, 7, -3]))
                # buud: SRC1 unsigned: lane1 bytes 255,254,3,4
                # 1000+1275+1524+21+32=3852
                m = run(mod, CASES["vpdpbuud"],
                        {1: acc, 2: src1, 3: src2})
                self.assertEqual(m.xmm[1],
                                 pack_d([400, 3852, 7, -3]))
                # Signed SRC2 distinguishes bssd from bsud:
                # SRC2 lane0 bytes all 0xFF (-1 signed, 255
                # unsigned), SRC1 lane0 1,2,3,4, acc 0.
                neg = pack_b([0xFF] * 4 + [0] * 12)
                m = run(mod, CASES["vpdpbssd"],
                        {1: 0, 2: src1, 3: neg})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 (-10) & 0xFFFFFFFF)
                m = run(mod, CASES["vpdpbsud"],
                        {1: 0, 2: src1, 3: neg})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 2550)
                # Saturation high: acc INT32_MAX, +1 product.
                one = pack_b([1] + [0] * 15)
                m = run(mod, CASES["vpdpbssds"],
                        {1: pack_d([(1 << 31) - 1, 0, 0, 0]),
                         2: one, 3: one})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 0x7FFFFFFF)
                # Non-saturating wraps to INT32_MIN.
                m = run(mod, CASES["vpdpbssd"],
                        {1: pack_d([(1 << 31) - 1, 0, 0, 0]),
                         2: one, 3: one})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 0x80000000)
                # Saturation low: acc INT32_MIN, product -1.
                minus_one = pack_b([0xFF] + [0] * 15)
                m = run(mod, CASES["vpdpbsuds"],
                        {1: pack_d([-(1 << 31), 0, 0, 0]),
                         2: minus_one, 3: one})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 0x80000000)
                m = run(mod, CASES["vpdpbuuds"],
                        {1: pack_d([(1 << 31) - 1, 0, 0, 0]),
                         2: one, 3: one})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 0x7FFFFFFF)
                # Memory SRC2.
                m = run(mod, [0xC4, 0xE2, 0x6B, 0x50, 0x08],
                        {1: acc, 2: src1},
                        {0: 0x1000}, {0x1000: src2})
                self.assertEqual(m.xmm[1],
                                 pack_d([400, 1036, 7, -3]))

if __name__ == "__main__":
    unittest.main()
