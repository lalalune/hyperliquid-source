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


# vpminuw/vpmaxuw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpminuw": [0x62, 0xF2, 0x6D, 0x0B, 0x3A, 0xCB],
         "vpmaxuw": [0x62, 0xF2, 0x6D, 0x0B, 0x3E, 0xCB],
         "vpminuwz": [0x62, 0xF2, 0x6D, 0x8B, 0x3A, 0xCB],
         "vpmaxuwz": [0x62, 0xF2, 0x6D, 0x8B, 0x3E, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


# Native vectors (AVX512BW/VL execution):
# unsigned word lanes; note 0x8000 vs
# 0x7fff (min 0x7fff, max 0x8000).
OLD = pack([0xA0 + i for i in range(8)])
SRC1 = pack([0, 0xFFFF, 0x8000, 0x7FFF,
             1000, 50000, 12345, 40000])
SRC2 = pack([1, 0xFFFE, 0x7FFF, 0x8000,
             2000, 40000, 12345, 40001])
MINFULL = [0x0000, 0xFFFE, 0x7FFF, 0x7FFF,
           0x03E8, 0x9C40, 0x3039, 0x9C40]
MAXFULL = [0x0001, 0xFFFF, 0x8000, 0x8000,
           0x07D0, 0xC350, 0x3039, 0x9C41]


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
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x3E, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaxuw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x3A, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpminuw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F, 0F3A, none),
                # wrong opcode (3B vpminuq W=0
                # encoding space, 3F, FF), W=1,
                # dest above xmm15 (R' cleared),
                # second source above xmm15
                # (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x3B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x3F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x3E, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x3A, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x3A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpminuw"):
                m = run(mod, CASES["vpminuw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack([
                    0xA0, 0xFFFE, 0xA2, 0x7FFF,
                    0x03E8, 0xA5, 0x3039, 0xA7]))
            with self.subTest(mod=mod.__name__, op="vpminuwz"):
                m = run(mod, CASES["vpminuwz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack([
                    0, 0xFFFE, 0, 0x7FFF, 0x03E8, 0, 0x3039, 0]))
            with self.subTest(mod=mod.__name__, op="vpmaxuw"):
                m = run(mod, CASES["vpmaxuw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack([
                    0xA0, 0xFFFF, 0xA2, 0x8000,
                    0x07D0, 0xA5, 0x3039, 0xA7]))
            with self.subTest(mod=mod.__name__, op="vpmaxuwz"):
                m = run(mod, CASES["vpmaxuwz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack([
                    0, 0xFFFF, 0, 0x8000, 0x07D0, 0, 0x3039, 0]))
            with self.subTest(mod=mod.__name__, op="vpminuw-fullmask"):
                m = run(mod, CASES["vpminuw"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(MINFULL))
            with self.subTest(mod=mod.__name__, op="vpmaxuw-fullmask"):
                m = run(mod, CASES["vpmaxuw"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(MAXFULL))
            with self.subTest(mod=mod.__name__, op="mem-max-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x3E, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5A})
                self.assertEqual(m.xmm[1], pack([
                    0, 0xFFFF, 0, 0x8000, 0x07D0, 0, 0x3039, 0]))
            with self.subTest(mod=mod.__name__, op="mem-min-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x3A, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], pack(MINFULL))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # dest xmm3 = second source, mask lane0 only:
                # lane0 min(0,1)=0, rest old xmm3.
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x3A, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x01})
                expect = pack([0] + [
                    (SRC2 >> (16 * i)) & 0xFFFF for i in range(1, 8)])
                self.assertEqual(m.xmm[3], expect)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x3E, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x01})
                expect = pack([1] + [
                    (SRC1 >> (16 * i)) & 0xFFFF for i in range(1, 8)])
                self.assertEqual(m.xmm[2], expect)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpminuw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
