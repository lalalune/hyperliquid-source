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


# vpmulhw xmm1{k3}, xmm2, xmm3 and {z} form
CASES = {"vpmulhw": [0x62, 0xF1, 0x6D, 0x0B, 0xE5, 0xCB],
         "vpmulhwz": [0x62, 0xF1, 0x6D, 0x8B, 0xE5, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


A = pack([0x8000, 0xFFFF, 0x4000, 0x1234, 0x0002, 0x7FFF, 0x8001, 0x0100])
B = pack([0x8000, 0xFFFF, 0x4000, 0x5678, 0x8000, 0x0002, 0xFFFF, 0xFF00])
OLD = pack([0xA000 + i for i in range(8)])
HW = [0x4000, 0x0000, 0x1000, 0x0626, 0xFFFF, 0x0000, 0x0000, 0xFFFF]
S1 = pack([0x4000, -32768, 32767, -1, 0x1234, -0x1234, 1000, -1000])
S2 = pack([0x4000, -32768, 2, 32767, 0x1000, 0x1000, 1000, 1000])
OLD2 = pack([0xA0 + i for i in range(8)])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpmulhw")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                # EVEX.W=1 also decodes (W ignored,
                # native-verified execution).
                row = dec(mod, [0x62, 0xF1, 0xED, 0x0B, 0xE5, 0xCB])
                self.assertEqual((row.op, row.cc),
                                 ("vpmulhw", 2 | (3 << 8)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8B, 0xE5, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmulhw", "m", 16,
                                  2 | (3 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE5, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmulhw", "m", -16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0x51, 0x2D, 0x09, 0xE5, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhw", ("x", 9), ("x", 11),
                                  10 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit,
                # broadcast, V' cleared, wrong pp
                # (none/F3/F2), U=0, wrong mm
                # (0F38/none), wrong opcode, dest
                # above xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xE6, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xE5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xE5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/VL vectors.
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpmulhw"], {1: OLD, 2: A, 3: B},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(HW))
            with self.subTest(mod=mod.__name__, op="mask3c"):
                m = run(mod, CASES["vpmulhw"], {1: OLD, 2: A, 3: B},
                        k={3: 0x3C})
                self.assertEqual(m.xmm[1], pack(
                    [0xA000, 0xA001, 0x1000, 0x0626,
                     0xFFFF, 0x0000, 0xA006, 0xA007]))
            with self.subTest(mod=mod.__name__, op="mask3cz"):
                m = run(mod, CASES["vpmulhwz"], {1: OLD, 2: A, 3: B},
                        k={3: 0x3C})
                self.assertEqual(m.xmm[1], pack(
                    [0, 0, 0x1000, 0x0626, 0xFFFF, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="sign-full"):
                m = run(mod, CASES["vpmulhw"], {1: OLD2, 2: S1, 3: S2},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(
                    [0x1000, 0x4000, 0x0000, 0xFFFF,
                     0x0123, 0xFEDC, 0x000F, 0xFFF0]))
            with self.subTest(mod=mod.__name__, op="sign-mask55"):
                m = run(mod, CASES["vpmulhw"], {1: OLD2, 2: S1, 3: S2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(
                    [0x1000, 0xA1, 0x0000, 0xA3,
                     0x0123, 0xA5, 0x000F, 0xA7]))
            with self.subTest(mod=mod.__name__, op="sign-mask55z"):
                m = run(mod, CASES["vpmulhwz"], {1: OLD2, 2: S1, 3: S2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(
                    [0x1000, 0, 0x0000, 0, 0x0123, 0, 0x000F, 0]))
            with self.subTest(mod=mod.__name__, op="mem-z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8B, 0xE5, 0x48, 0x01],
                        {1: OLD, 2: A}, {0: 0x1000}, {0x1010: B},
                        k={3: 0x3C})
                self.assertEqual(m.xmm[1], pack(
                    [0, 0, 0x1000, 0x0626, 0xFFFF, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-z-k7-neg"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE5, 0x48, 0xFF],
                        {1: OLD, 2: A}, {0: 0x1000}, {0x0FF0: B},
                        k={7: 0x3C})
                self.assertEqual(m.xmm[1], pack(
                    [0, 0, 0x1000, 0x0626, 0xFFFF, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE5, 0xD3],
                        {2: A, 3: B}, k={3: 0xA5})
                self.assertEqual(m.xmm[2], pack(
                    [0x4000, 0xFFFF, 0x1000, 0x1234,
                     0x0002, 0x0000, 0x8001, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE5, 0xDB],
                        {2: A, 3: B}, k={3: 0x3C})
                self.assertEqual(m.xmm[3], pack(
                    [0x8000, 0xFFFF, 0x1000, 0x0626,
                     0xFFFF, 0x0000, 0xFFFF, 0xFF00]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmulhw"], {1: OLD, 2: A, 3: B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpmulhwz"], {1: OLD, 2: A, 3: B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
