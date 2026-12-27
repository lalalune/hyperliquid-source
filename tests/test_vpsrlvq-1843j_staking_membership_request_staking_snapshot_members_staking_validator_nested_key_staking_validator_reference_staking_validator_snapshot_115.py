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


# vpsrlvq xmm1{k3}, xmm2, xmm3, plain and {z}
CASES = {"vpsrlvq": [0x62, 0xF2, 0xED, 0x0B, 0x45, 0xCB],
         "vpsrlvqz": [0x62, 0xF2, 0xED, 0x8B, 0x45, 0xCB]}


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = packq([0xA000000000000000, 0xB111111111111111])
SRC = packq([0x8000000000000001, 0x0123456789ABCDEF])
CNT = packq([1, 4])
FULL = packq([0x4000000000000000, 0x00123456789ABCDE])
M1 = packq([0x4000000000000000, 0xB111111111111111])
Z2 = packq([0, 0x00123456789ABCDE])
C063 = packq([0x8000000000000001, 0])
C630Z = packq([1, 0x0123456789ABCDEF])
C408 = packq([0x0000000000800000, 0x000123456789ABCD])
BCST3 = packq([0xA000000000000000, 0x002468ACF13579BD])
BCST1Z = packq([0x4000000000000000, 0x0091A2B3C4D5E6F7])
ALIAS1 = packq([0x4000000000000000, 0x0123456789ABCDEF])
ALIAS2 = packq([1, 0x00123456789ABCDE])
ALIAS3 = packq([0, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x45, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsrlvq", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x45, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlvq", "m", -16, 2 | (1 << 8)))
                # broadcast m64: disp8 x8
                row = dec(mod, [0x62, 0xF2, 0xED, 0x1A, 0x45, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsrlvq", "m", 8,
                                  2 | (2 << 8) | (1 << 17), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x9A, 0x45, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsrlvq", "m", -8,
                                  2 | (2 << 8) | (1 << 16) | (1 << 17)))
                # aaa=0 unmasked (plain and z),
                # W=0 (vpsrlvd), 256-bit,
                # 512-bit, L'L=11, b=1 register
                # form, V' cleared (data
                # xmm18), wrong pp (none, F3,
                # F2), U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode (incl.
                # 47 vpsllvq, 46), dest above
                # xmm15 (R' cleared), counts
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x45, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x03, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x45, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x47, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x45, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x45, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (old
            # dest a000../b111.., data
            # 8000..01/0123..ef in xmm2,
            # counts in xmm3).
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: CNT}, k={3: 3})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="full-z"):
                m = run(mod, CASES["vpsrlvqz"], {1: OLD, 2: SRC, 3: CNT}, k={3: 3})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="mask1-merge"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: CNT}, k={3: 1})
                self.assertEqual(m.xmm[1], M1)
            with self.subTest(mod=mod.__name__, op="mask2-zero"):
                m = run(mod, CASES["vpsrlvqz"], {1: OLD, 2: SRC, 3: CNT}, k={3: 2})
                self.assertEqual(m.xmm[1], Z2)
            with self.subTest(mod=mod.__name__, op="counts-0-63"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: packq([0, 63])}, k={3: 3})
                self.assertEqual(m.xmm[1], C063)
            with self.subTest(mod=mod.__name__, op="counts-64-65"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: packq([64, 65])}, k={3: 3})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="counts-max-64"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: packq([0xFFFFFFFFFFFFFFFF, 64])}, k={3: 3})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="counts-63-0-z"):
                m = run(mod, CASES["vpsrlvqz"], {1: OLD, 2: SRC, 3: packq([63, 0])}, k={3: 3})
                self.assertEqual(m.xmm[1], C630Z)
            with self.subTest(mod=mod.__name__, op="counts-40-8"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: packq([40, 8])}, k={3: 3})
                self.assertEqual(m.xmm[1], C408)
            with self.subTest(mod=mod.__name__, op="mem-k7z-mask2"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x45, 0x48, 0x01],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x1010: CNT}, k={7: 2})
                self.assertEqual(m.xmm[1], Z2)
            with self.subTest(mod=mod.__name__, op="mem-negdisp-mask0"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x45, 0x48, 0xFF],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x0FF0: CNT}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="bcst3-k2-mask2"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x1A, 0x45, 0x48, 0x01],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x1008: 3}, k={2: 2})
                self.assertEqual(m.xmm[1], BCST3)
            with self.subTest(mod=mod.__name__, op="bcst1-z-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x9A, 0x45, 0x48, 0xFF],
                        {1: OLD, 2: SRC}, {0: 0x1000}, {0x0FF8: 1}, k={2: 3})
                self.assertEqual(m.xmm[1], BCST1Z)
            with self.subTest(mod=mod.__name__, op="alias-dest-data"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x45, 0xD3],
                        {2: SRC, 3: CNT}, k={3: 1})
                self.assertEqual(m.xmm[2], ALIAS1)
            with self.subTest(mod=mod.__name__, op="alias-dest-counts"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x45, 0xDB],
                        {2: SRC, 3: CNT}, k={3: 2})
                self.assertEqual(m.xmm[3], ALIAS2)
            with self.subTest(mod=mod.__name__, op="alias-data-counts"):
                m = run(mod, [0x62, 0xF2, 0xE5, 0x0B, 0x45, 0xCB],
                        {1: OLD, 3: CNT}, k={3: 3})
                self.assertEqual(m.xmm[1], ALIAS3)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: CNT}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpsrlvqz"], {1: OLD, 2: SRC, 3: CNT}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mask-overwide"):
                m = run(mod, CASES["vpsrlvq"], {1: OLD, 2: SRC, 3: CNT}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)

if __name__ == "__main__":
    unittest.main()
