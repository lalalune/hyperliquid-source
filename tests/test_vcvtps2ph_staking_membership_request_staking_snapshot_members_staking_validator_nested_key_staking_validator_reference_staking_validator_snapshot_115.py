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


REG = [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0xD1]


def floats(values):
    return struct.unpack("<Q", struct.pack("<4f", *values)[:8])[0] |         struct.unpack("<Q", struct.pack("<4f", *values)[8:])[0] << 64


def halves(values):
    return sum(v << (16 * i) for i, v in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG + [0x00])
                self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                 ("vcvtps2ph", 7, ("x", 1), ("x", 2), 0))
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0x50, 0x01, 0x01])
                self.assertEqual((row.size, row.a[0], row.a[4], row.b, row.cc),
                                 (8, "m", 8, ("x", 2), 1))
                row = dec(mod, [0x62, 0x53, 0x7D, 0x08, 0x1D, 0xCA, 0x00])
                self.assertEqual((row.a, row.b), (("x", 10), ("x", 9)))
                for raw in ([0x62, 0xF3, 0x7D, 0x09, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x28, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x18, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x88, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7D, 0x00, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0xFD, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x75, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xF3, 0x7C, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xE3, 0x7D, 0x08, 0x1D, 0xD1, 0x00],
                            [0x62, 0xB3, 0x7D, 0x08, 0x1D, 0xD1, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native AVX512F/VL+F16C vectors.
        cases = [
            ([1.0, -2.5, 65504.0, 65519.0],
             {0: [0x3C00, 0xC100, 0x7BFF, 0x7BFF],
              1: [0x3C00, 0xC100, 0x7BFF, 0x7BFF],
              2: [0x3C00, 0xC100, 0x7BFF, 0x7C00],
              3: [0x3C00, 0xC100, 0x7BFF, 0x7BFF],
              4: [0x3C00, 0xC100, 0x7BFF, 0x7BFF],
              0xF8: [0x3C00, 0xC100, 0x7BFF, 0x7BFF]}),
            ([65520.0, 70000.0, -70000.0, 2 ** -25],
             {0: [0x7C00, 0x7C00, 0xFC00, 0x0000],
              1: [0x7BFF, 0x7BFF, 0xFC00, 0x0000],
              2: [0x7C00, 0x7C00, 0xFBFF, 0x0001],
              3: [0x7BFF, 0x7BFF, 0xFBFF, 0x0000]}),
            ([2 ** -25, 3 * 2 ** -25, 1 + 2 ** -11, -(1 + 2 ** -11)],
             {0: [0x0000, 0x0002, 0x3C00, 0xBC00],
              1: [0x0000, 0x0001, 0x3C00, 0xBC01],
              2: [0x0001, 0x0002, 0x3C01, 0xBC00],
              3: [0x0000, 0x0001, 0x3C00, 0xBC00]}),
        ]
        for mod in MODS:
            for values, by_imm in cases:
                for imm, expected in by_imm.items():
                    with self.subTest(mod=mod.__name__, imm=imm, values=values):
                        m = run(mod, REG + [imm],
                                {1: (1 << 128) - 1, 2: floats(values)})
                        self.assertEqual(m.xmm[1], halves(expected))
            with self.subTest(mod=mod.__name__, op="nan-inf-zero"):
                src = sum(b << (32 * i) for i, b in enumerate(
                    [0x7FC00000, 0xFFC12345, 0x7F800000, 0x80000000]))
                m = run(mod, REG + [0], {2: src})
                self.assertEqual(m.xmm[1],
                                 halves([0x7E00, 0xFE09, 0x7C00, 0x8000]))
            with self.subTest(mod=mod.__name__, op="mem-dest"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0x50, 0x01, 0x02],
                        {2: floats([1.0, -2.5, 65504.0, 65519.0])},
                        {0: 0x1000}, {0x1008: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1008, 8),
                                 halves([0x3C00, 0xC100, 0x7BFF, 0x7C00]))
                self.assertEqual(m.memory.read(0x1010, 8), (1 << 64) - 1)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x1D, 0xD2, 0x00],
                        {2: floats([1.0, -2.5, 65504.0, 65519.0])})
                self.assertEqual(m.xmm[2],
                                 halves([0x3C00, 0xC100, 0x7BFF, 0x7BFF]))


if __name__ == "__main__":
    unittest.main()
