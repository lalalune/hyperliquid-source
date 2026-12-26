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
EXPECTED = {'staking_membership_request115': ['vpshufbitqmb', 'vpmovb2m', 'vpmovw2m', 'vpmovd2m', 'vpmovq2m'], 'staking_snapshot_members115': ['vpshufbitqmb', 'vpmovb2m', 'vpmovw2m', 'vpmovd2m', 'vpmovq2m'], 'staking_validator_nested_key115': ['vpshufbitqmb', 'vpmovb2m', 'vpmovw2m', 'vpmovd2m', 'vpmovq2m'], 'staking_validator_reference115': ['vpshufbitqmb', 'vpmovb2m', 'vpmovw2m', 'vpmovd2m', 'vpmovq2m'], 'staking_validator_snapshot115': ['vpshufbitqmb', 'vpmovb2m', 'vpmovw2m', 'vpmovd2m', 'vpmovq2m']}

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


# vpmov*2m encodings: k1, xmm2.
PMOV = {"vpmovb2m": [0x62, 0xF2, 0x7E, 0x08, 0x29, 0xCA],
        "vpmovw2m": [0x62, 0xF2, 0xFE, 0x08, 0x29, 0xCA],
        "vpmovd2m": [0x62, 0xF2, 0x7E, 0x08, 0x39, 0xCA],
        "vpmovq2m": [0x62, 0xF2, 0xFE, 0x08, 0x39, 0xCA]}
ELEM = {"vpmovb2m": (8, 16), "vpmovw2m": (16, 8),
        "vpmovd2m": (32, 4), "vpmovq2m": (64, 2)}
INDEX = [0, 7, 63, 1, 64, 127, 255, 8,
         1, 8, 0, 7, 65, 128, 2, 9]
INDEX_VAL = int.from_bytes(bytes(INDEX), "little")
DATA = ((1 << 0) | (1 << 7) | (1 << 63)
        | ((1 << 1) | (1 << 8)) << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                if "vpshufbitqmb" in EXPECTED[mod.__name__]:
                    row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB])
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.size),
                                     ("vpshufbitqmb", ("k", 1),
                                      ("x", 3), 2, 6))
                    mem = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x08])
                    self.assertEqual(mem.b[0], "m")
                    # EVEX compressed disp8 is scaled by 16.
                    disp = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F,
                                     0x48, 0x01])
                    self.assertEqual((disp.size, disp.b[4]), (7, 16))
                    # Extended registers stay in xmm0-15/k0-7.
                    ext = dec(mod, [0x62, 0xD2, 0x2D, 0x08, 0x8F, 0xD3])
                    self.assertEqual((ext.a, ext.b, ext.cc),
                                     (("k", 2), ("x", 11), 10))
                    for bad in ([0x62, 0xF2, 0x6D, 0x28, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6D, 0x09, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6D, 0x88, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6D, 0x18, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6D, 0x00, 0x8F, 0xCB],
                                [0x62, 0xF1, 0x6D, 0x08, 0x8F, 0xCB],
                                [0x62, 0x72, 0x6D, 0x08, 0x8F, 0xCB],
                                [0x62, 0xB2, 0x6D, 0x08, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6C, 0x08, 0x8F, 0xCB],
                                [0x62, 0xF2, 0xED, 0x08, 0x8F, 0xCB],
                                [0x62, 0xF2, 0x6D, 0x08, 0x8E, 0xCB]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
                for op, raw in PMOV.items():
                    if op not in EXPECTED[mod.__name__]:
                        continue
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.size),
                                     (op, ("k", 1), ("x", 2), None, 6))
                    for bad in (raw[:3] + [0x28] + raw[4:],
                                raw[:3] + [0x09] + raw[4:],
                                raw[:5] + [0x08],
                                [0x62, 0x72] + raw[2:],
                                [0x62, 0xB2] + raw[2:]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
                if "vpmovb2m" in EXPECTED[mod.__name__]:
                    ext = dec(mod, [0x62, 0xD2, 0x7E, 0x08, 0x29, 0xD9])
                    self.assertEqual((ext.op, ext.a, ext.b),
                                     ("vpmovb2m", ("k", 3), ("x", 9)))
                    for bad in ([0x62, 0xF2, 0x76, 0x08, 0x29, 0xCA],
                                [0x62, 0xF2, 0x7D, 0x08, 0x29, 0xCA]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                if "vpshufbitqmb" in EXPECTED[mod.__name__]:
                    # Verified against native AVX512BITALG:
                    # index bytes select bits (index & 63)
                    # of each data qword, giving 0x1377.
                    m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB],
                            {2: INDEX_VAL, 3: DATA})
                    self.assertEqual(m.k[1], 0x1377)
                    self.assertEqual(m.k[0], 0)
                    self.assertEqual(len(m.k), 8)
                    self.assertEqual(m.xmm[2], INDEX_VAL)
                    self.assertEqual(m.xmm[3], DATA)
                    m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F,
                                  0x48, 0x01],
                            {2: INDEX_VAL}, {0: 0x1000},
                            {0x1010: DATA})
                    self.assertEqual(m.k[1], 0x1377)
                for op, raw in PMOV.items():
                    if op not in EXPECTED[mod.__name__]:
                        continue
                    bits, count = ELEM[op]
                    chosen = [i for i in range(count)
                              if i % 3 == 0 or i == count - 1]
                    src = 0
                    for i in range(count):
                        # Low bits set everywhere; only the
                        # sign bit may reach the mask.
                        src |= 1 << (bits * i)
                        if i in chosen:
                            src |= 1 << (bits * i + bits - 1)
                    expected = sum(1 << i for i in chosen)
                    m = run(mod, raw, {2: src})
                    self.assertEqual(m.k[1], expected)
                    self.assertEqual(m.xmm[2], src)


if __name__ == "__main__":
    unittest.main()
