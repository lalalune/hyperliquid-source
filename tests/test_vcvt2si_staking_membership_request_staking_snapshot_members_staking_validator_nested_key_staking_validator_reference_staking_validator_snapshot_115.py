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


# vcvtss2si/vcvttss2si/vcvtsd2si/vcvttsd2si eax, xmm1 (as/objdump)
CASES = {'vcvtss2si': [0xC5, 0xFA, 0x2D, 0xC1],
         'vcvttss2si': [0xC5, 0xFA, 0x2C, 0xC1],
         'vcvtsd2si': [0xC5, 0xFB, 0x2D, 0xC1],
         'vcvttsd2si': [0xC5, 0xFB, 0x2C, 0xC1]}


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
                    self.assertEqual(row.a, ("r", 0))
                    self.assertEqual(row.b, ("x", 1))
                    self.assertEqual(row.width, 4)
                    mem = raw[:-1] + [0]
                    self.assertEqual(dec(mod, mem).op, op)
                    # VEX.L is ignored (LIG) for these forms.
                    lig = [raw[0], raw[1] | 4] + raw[2:]
                    self.assertEqual(dec(mod, lig).op, op)
                    # VEX.vvvv is reserved (must be 1111b): #UD.
                    bad = [raw[0], raw[1] & ~8] + raw[2:]
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Three-byte VEX W1: vcvtss2si rax, xmm1.
                row = dec(mod, [0xC4, 0xE1, 0xFA, 0x2D, 0xC1])
                self.assertEqual((row.op, row.a, row.b, row.width),
                                 ("vcvtss2si", ("r", 0), ("x", 1), 8))
                # Extended registers: vcvtss2si r8d, xmm9.
                row = dec(mod, [0xC4, 0x41, 0x7A, 0x2D, 0xC1])
                self.assertEqual((row.a, row.b), (("r", 8), ("x", 9)))
                # W1 memory: vcvtsd2si rax, [rax].
                row = dec(mod, [0xC4, 0xE1, 0xFB, 0x2D, 0x00])
                self.assertEqual((row.op, row.width), ("vcvtsd2si", 8))
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        # (op, source xmm1 bits, expected eax); rounding forms
        # prove ties-to-even, truncating forms prove truncation.
        cases = [
            ("vcvtss2si", f32(2.5), 2),
            ("vcvtss2si", f32(3.5), 4),
            ("vcvtss2si", f32(-2.5), (-2) & 0xFFFFFFFF),
            ("vcvttss2si", f32(2.9), 2),
            ("vcvttss2si", f32(-2.9), (-2) & 0xFFFFFFFF),
            ("vcvtsd2si", f64(2.5), 2),
            ("vcvtsd2si", f64(-3.5), (-4) & 0xFFFFFFFF),
            ("vcvttsd2si", f64(-2.9), (-2) & 0xFFFFFFFF),
            # Indefinite integer value: NaN, +inf, overflow.
            ("vcvtss2si", 0x7FC00000, 0x80000000),
            ("vcvttsd2si", f64(float("inf")), 0x80000000),
            ("vcvtss2si", f32(3.0e9), 0x80000000),
            ("vcvtsd2si", f64(-2147483648.0), 0x80000000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, src, expected in cases:
                    m = run(mod, CASES[op], {1: src})
                    self.assertEqual(m.regs[0], expected, op)
                # Memory source reads only the scalar size.
                raw = CASES["vcvtss2si"][:-1] + [0]
                m = run(mod, raw, {}, {0: 0x1000},
                        {0x1000: f32(7.5) | (0xFFFFFFFF << 32)})
                self.assertEqual(m.regs[0], 8)
                raw = CASES["vcvttsd2si"][:-1] + [0]
                m = run(mod, raw, {}, {0: 0x1000},
                        {0x1000: f64(-7.9)})
                self.assertEqual(m.regs[0], (-7) & 0xFFFFFFFF)
                # W1 destination: full 64-bit result, no truncation
                # to 32 bits; overflow gives the 64-bit indefinite.
                m = run(mod, [0xC4, 0xE1, 0xFB, 0x2D, 0xC1],
                        {1: f64(5000000000.5)})
                self.assertEqual(m.regs[0], 5000000000)
                m = run(mod, [0xC4, 0xE1, 0xFA, 0x2C, 0xC1],
                        {1: 0xFF800000})
                self.assertEqual(m.regs[0], 1 << 63)

if __name__ == "__main__":
    unittest.main()
