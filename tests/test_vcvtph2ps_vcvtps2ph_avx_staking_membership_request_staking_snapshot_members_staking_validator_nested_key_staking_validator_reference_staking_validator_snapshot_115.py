import math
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


PH2PS = [196, 226, 121, 19, 194]
PS2PH = [196, 227, 121, 29, 208, 0]


def fvec(*vals):
    return int.from_bytes(struct.pack("<4f", *vals), "little")


def hvec(*vals):
    return sum(v << (16 * i) for i, v in enumerate(vals))


def lanes(m, reg=0):
    return struct.unpack("<4f", m.xmm[reg].to_bytes(16, "little"))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, PH2PS)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvtph2ps", ("x", 0), ("x", 2)))
                mem = PH2PS[:4] + [0x00]
                self.assertEqual(dec(mod, mem).b[0], "m")
                row = dec(mod, PS2PH)
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("vcvtps2ph", ("x", 0), ("x", 2), 0))
                mem = PS2PH[:4] + [0x10, 4]
                row = dec(mod, mem)
                self.assertEqual((row.a[0], row.b, row.target),
                                 ("m", ("x", 2), 4))

    def test_ph2ps(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # 1.0, -2.0, +inf, smallest half subnormal
                m = run(mod, PH2PS,
                        {2: hvec(0x3C00, 0xC000, 0x7C00, 0x0001)})
                self.assertEqual(lanes(m), (1.0, -2.0, float("inf"), 2 ** -24))
                # NaN, -0.0, largest finite half, half subnormal
                m = run(mod, PH2PS,
                        {2: hvec(0x7E01, 0x8000, 0x7BFF, 0x03FF)})
                got = lanes(m)
                self.assertTrue(math.isnan(got[0]))
                self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0x80000000)
                self.assertEqual(got[2], 65504.0)
                self.assertEqual(got[3], 1023 * 2 ** -24)

    def test_ps2ph(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, PS2PH,
                        {0: (1 << 128) - 1,
                         2: fvec(1.0, -2.0, float("inf"), 65504.0)})
                self.assertEqual(m.xmm[0],
                                 hvec(0x3C00, 0xC000, 0x7C00, 0x7BFF))
                # NaN and signed zeros
                m = run(mod, PS2PH,
                        {2: fvec(float("nan"), -0.0, 0.0, float("-inf"))})
                low = m.xmm[0]
                self.assertEqual((low & 0x7C00, bool(low & 0x3FF)),
                                 (0x7C00, True))
                self.assertEqual(low >> 16 & 0xFFFF, 0x8000)
                self.assertEqual(low >> 32 & 0xFFFF, 0x0000)
                self.assertEqual(low >> 48 & 0xFFFF, 0xFC00)
                # Rounding: 1 + 2^-11 is halfway between
                # 1.0 and the next half; -that likewise.
                vals = {2: fvec(1 + 2 ** -11, -(1 + 2 ** -11),
                                2 ** -25, 70000.0)}
                expect = {0: hvec(0x3C00, 0xBC00, 0x0000, 0x7C00),
                          1: hvec(0x3C00, 0xBC01, 0x0000, 0x7BFF),
                          2: hvec(0x3C01, 0xBC00, 0x0001, 0x7C00),
                          3: hvec(0x3C00, 0xBC00, 0x0000, 0x7BFF),
                          4: hvec(0x3C00, 0xBC00, 0x0000, 0x7C00)}
                for imm, want in expect.items():
                    raw = PS2PH[:5] + [imm]
                    self.assertEqual(run(mod, raw, vals).xmm[0], want,
                                     f"imm8={imm}")
                # Subnormal half result and negative overflow
                m = run(mod, PS2PH[:5] + [2],
                        {2: fvec(2 ** -24, -70000.0, 0.0, 0.0)})
                self.assertEqual(m.xmm[0] & 0xFFFF, 0x0001)
                self.assertEqual(m.xmm[0] >> 16 & 0xFFFF, 0xFBFF)
                # Memory destination, imm8=4 (MXCSR rounding)
                raw = PS2PH[:4] + [0x10, 4]
                m = run(mod, raw, {2: fvec(1.0, 2.0, 3.0, 4.0)},
                        regs={0: 0x2000})
                self.assertEqual(m.memory.read(0x2000, 8),
                                 hvec(0x3C00, 0x4000, 0x4200, 0x4400))

if __name__ == "__main__":
    unittest.main()
