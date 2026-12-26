import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

MODS = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115,)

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


# eax, xmm1 (3-byte VEX): pp F3=2 / F2=3, opcode 2D cvt / 2C cvtt
CASES = {'vcvtss2si': [196, 225, 122, 45, 193],
         'vcvtsd2si': [196, 225, 123, 45, 193],
         'vcvttss2si': [196, 225, 122, 44, 193],
         'vcvttsd2si': [196, 225, 123, 44, 193]}


def f32(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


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
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # W=1: vcvtss2si rax, xmm1
                row = dec(mod, [196, 225, 250, 45, 193])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 0), ("x", 1), 8))
                # Extended: vcvtsd2si r8, xmm9
                row = dec(mod, [196, 65, 251, 45, 193])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 8), ("x", 9), 8))
                # VEX.vvvv is reserved (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [196, 225, 114, 45, 193])
                # L=1 is not encodable for these scalar forms.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [196, 225, 126, 45, 193])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Round to nearest even vs truncation.
                m = run(mod, CASES['vcvtss2si'], {1: f32(2.5)})
                self.assertEqual(m.regs[0], 2)
                m = run(mod, CASES['vcvtss2si'], {1: f32(3.5)})
                self.assertEqual(m.regs[0], 4)
                m = run(mod, CASES['vcvtss2si'], {1: f32(-2.5)})
                self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFF)
                m = run(mod, CASES['vcvttss2si'], {1: f32(2.9)})
                self.assertEqual(m.regs[0], 2)
                m = run(mod, CASES['vcvttss2si'], {1: f32(-2.9)})
                self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFF)
                m = run(mod, CASES['vcvtsd2si'], {1: f64(2.5)})
                self.assertEqual(m.regs[0], 2)
                m = run(mod, CASES['vcvttsd2si'], {1: f64(-2.9)})
                self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFF)
                # Indefinite value: NaN, infinity, overflow.
                for op, bits in [('vcvtss2si', f32(float('nan'))),
                                 ('vcvttss2si', f32(float('inf'))),
                                 ('vcvtss2si', f32(3e9)),
                                 ('vcvtsd2si', f64(-3e9)),
                                 ('vcvttsd2si', f64(1e30))]:
                    m = run(mod, CASES[op], {1: bits})
                    self.assertEqual(m.regs[0], 0x80000000, op)
                # Memory forms read 4 (ss) / 8 (sd) bytes.
                m = run(mod, CASES['vcvtss2si'][:-1] + [0], {},
                        {0: 0x1000}, {0x1000: f32(7.5)})
                self.assertEqual(m.regs[0], 8)
                m = run(mod, CASES['vcvttsd2si'][:-1] + [0], {},
                        {0: 0x1000}, {0x1000: f64(-7.9)})
                self.assertEqual(m.regs[0], (-7) & 0xFFFFFFFF)
                # W=1 64-bit destination, extended registers.
                m = run(mod, [196, 225, 250, 45, 193],
                        {1: f32(-123456.5)})
                self.assertEqual(m.regs[0], (-123456) & (1 << 64) - 1
                                 if False else (-123456) % (1 << 64))
                m = run(mod, [196, 65, 251, 45, 193],
                        {9: f64(5000000000.5)})
                self.assertEqual(m.regs[8], 5000000000)

if __name__ == "__main__":
    unittest.main()
