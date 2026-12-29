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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpmovd2m k1, xmm2 (W=0) / vpmovq2m k1, xmm2 (W=1)
CASES = {"vpmovd2m": [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
         "vpmovq2m": [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]}

# Native vectors, dwords little-endian:
# A: 80000000 7fffffff ffffffff 00000001 -> d2m 0b0101, q2m 0b00
# B: 00000001 ffffffff 80000000 7fffffff -> d2m 0b0110, q2m 0b01
PAT = {"A": [0x80000000, 0x7FFFFFFF, 0xFFFFFFFF, 0x00000001],
       "B": [0x00000001, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF]}
XMM = {name: sum(d << (32 * i) for i, d in enumerate(ds))
       for name, ds in PAT.items()}
EXPECT = {("vpmovd2m", "A"): 0b0101, ("vpmovq2m", "A"): 0b00,
          ("vpmovd2m", "B"): 0b0110, ("vpmovq2m", "B"): 0b01}
OLDK = (1 << 64) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.width),
                                     (("k", 1), ("x", 2), 16))
            with self.subTest(mod=mod.__name__):
                # vpmovd2m k7, xmm15 / vpmovq2m k0, xmm0
                row = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovd2m", ("k", 7), ("x", 15)))
                row = dec(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovq2m", ("k", 0), ("x", 0)))
                # EVEX.B=0 extends source to xmm8-15
                row = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xC9])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovd2m", ("k", 1), ("x", 9)))
                # L'L=01/10/11, aaa=1, z, EVEX.b,
                # pp none/F2 (pp=66 is vpminsd),
                # m-mmmm 0F/0F3A, vvvv != 1111,
                # V'=0, R=0, R'=0, X=0 (xmm16+),
                # memory r/m, opcode 38
                # (vpmovm2d), legacy/REX prefix
                # before EVEX.
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x39, 0xCA],
                            [0x62, 0xF2, 0xFE, 0x48, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x68, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x09, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x18, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x39, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x76, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x00, 0x39, 0xCA],
                            [0x62, 0x72, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x39, 0x09],
                            [0x62, 0xF2, 0x7E, 0x08, 0x38, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for name, raw in CASES.items():
                for pat in ("A", "B"):
                    with self.subTest(mod=mod.__name__, op=name, pat=pat):
                        m = run(mod, raw, {2: XMM[pat]},
                                k={1: OLDK})
                        self.assertEqual(m.k[1], EXPECT[(name, pat)])
                        self.assertEqual(m.xmm[2], XMM[pat])
            with self.subTest(mod=mod.__name__, op="k7-xmm15"):
                m = run(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xFF],
                        {15: XMM["A"]}, k={7: OLDK})
                self.assertEqual(m.k[7], 0b0101)
            with self.subTest(mod=mod.__name__, op="k0-xmm0"):
                m = run(mod, [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xC0],
                        {0: XMM["B"]}, k={0: OLDK})
                self.assertEqual(m.k[0], 0b01)
            with self.subTest(mod=mod.__name__, op="xmm9-src"):
                m = run(mod, [0x62, 0xD2, 0x7E, 0x08, 0x39, 0xC9],
                        {9: XMM["B"]}, k={1: OLDK})
                self.assertEqual(m.k[1], 0b0110)
            with self.subTest(mod=mod.__name__, op="zero-ones"):
                m = run(mod, CASES["vpmovd2m"], {2: 0}, k={1: OLDK})
                self.assertEqual(m.k[1], 0)
                m = run(mod, CASES["vpmovd2m"], {2: (1 << 128) - 1},
                        k={1: 0})
                self.assertEqual(m.k[1], 0b1111)
                m = run(mod, CASES["vpmovq2m"], {2: (1 << 128) - 1},
                        k={1: 0})
                self.assertEqual(m.k[1], 0b11)


if __name__ == "__main__":
    unittest.main()
