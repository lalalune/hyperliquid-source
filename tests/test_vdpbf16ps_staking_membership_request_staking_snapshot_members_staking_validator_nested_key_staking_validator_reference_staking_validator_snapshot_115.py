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


# dest xmm1, vvvv xmm2, r/m xmm3
RAW = [0x62, 0xF2, 0x6E, 0x08, 0x52, 0xCB]


def f(a, b, c, e):
    out = 0
    for i, v in enumerate((a, b, c, e)):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, RAW)
                self.assertEqual(row.op, "vdpbf16ps")
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("x", 3), 2, 6))
                for bad in ([0x62, 0xF2, 0x6E, 0x28, 0x52, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x52, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x52, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x52, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x09, 0x52, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x00, 0x52, 0xCB],
                            [0x62, 0xE2, 0x6E, 0x08, 0x52, 0xCB],
                            [0x62, 0xB2, 0x6E, 0x08, 0x52, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
                row = dec(mod, [0x62, 0x52, 0x2E, 0x08, 0x52, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, [0x62, 0xF2, 0x6E, 0x08, 0x52, 0x48, 0x01])
                self.assertEqual(row.b[4], 16)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Pairs (1,2).(2,3), (3,4).(2,1),
                # (0.5,-1).(1,2), (inf,0).(1,1) on dest
                # 1,2,3,4 gives 9, 12, 1.5, inf.
                s1 = 0x40003F80 | 0x40804040 << 32 | 0xBF803F00 << 64 | 0x00007F80 << 96
                s2 = 0x40404000 | 0x3F804000 << 32 | 0x40003F80 << 64 | 0x3F803F80 << 96
                m = run(mod, RAW, {1: f(1.0, 2.0, 3.0, 4.0), 2: s1, 3: s2})
                self.assertEqual(m.xmm[1], f(9.0, 12.0, 1.5, float("inf")))
                # High pair accumulates (and rounds)
                # before the low pair: native result.
                m = run(mod, RAW, {1: 0xC438CDF0, 2: 0x4092BB36,
                                   3: 0x444040CC})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x452CCC3B)
                # SNaN BF16 source quieted; inf*0 invalid.
                m = run(mod, RAW, {1: 0, 2: 0x3F807F81, 3: 0x3F803F80})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x7FC10000)
                m = run(mod, RAW, {1: 0, 2: 0x00007F80, 3: 0x3F800000})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0xFFC00000)
                # Destination QNaN payload preserved.
                m = run(mod, RAW, {1: 0x7FC12345, 2: 0x3F803F80,
                                   3: 0x3F803F80})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x7FC12345)
                # Memory r/m pair source.
                m = run(mod, [0x62, 0xF2, 0x6E, 0x08, 0x52, 0x08],
                        {1: f(1.0, 0.0, 0.0, 0.0), 2: 0x40003F80},
                        {0: 0x1000}, {0x1000: 0x40404000})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 struct.unpack("<I", struct.pack("<f", 9.0))[0])

if __name__ == "__main__":
    unittest.main()
