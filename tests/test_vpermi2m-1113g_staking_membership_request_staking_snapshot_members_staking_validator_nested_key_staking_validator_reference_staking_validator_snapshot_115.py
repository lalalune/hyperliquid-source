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


# vpermi2b/vpermi2w xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpermi2b": [0x62, 0xF2, 0x6D, 0x0B, 0x75, 0xCB],
         "vpermi2w": [0x62, 0xF2, 0xED, 0x0B, 0x75, 0xCB],
         "vpermi2bz": [0x62, 0xF2, 0x6D, 0x8B, 0x75, 0xCB],
         "vpermi2wz": [0x62, 0xF2, 0xED, 0x8B, 0x75, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


IDX_B = pack(8, list(range(31, 15, -1)))
TBL_B = pack(8, [0xB0 + i for i in range(16)])
TBL1_B = pack(8, [0xA0 + i for i in range(16)])
IDX_W = pack(16, list(range(15, 7, -1)))
TBL_W = pack(16, [0xB000 + i for i in range(8)])
TBL1_W = pack(16, [0xA000 + i for i in range(8)])
OLD_B = IDX_B
OLD_W = IDX_W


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
                                     (("x", 1), ("x", 3), 2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x75, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermi2w", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x75, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermi2b", "m", -16, 2 | (1 << 8)))
                # aaa=0 (unmasked, separate form), 256-bit,
                # broadcast, V' cleared, wrong pp, U=0,
                # wrong mm, dest above xmm15 (R'
                # cleared), table above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x75, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x75, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x75, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x75, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x75, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512VBMI/BW/VL vectors.
            with self.subTest(mod=mod.__name__, op="vpermi2b"):
                m = run(mod, CASES["vpermi2b"], {1: IDX_B, 2: TBL1_B, 3: TBL_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xBF] + list(range(30, 16, -1)) + [0xB0]))
            with self.subTest(mod=mod.__name__, op="vpermi2bz"):
                m = run(mod, CASES["vpermi2bz"], {1: IDX_B, 2: TBL1_B, 3: TBL_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xBF] + [0] * 14 + [0xB0]))
            with self.subTest(mod=mod.__name__, op="vpermi2w"):
                m = run(mod, CASES["vpermi2w"], {1: IDX_W, 2: TBL1_W, 3: TBL_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xB007, 14, 0xB005, 12, 11,
                                                      10, 9, 8]))
            with self.subTest(mod=mod.__name__, op="vpermi2wz"):
                m = run(mod, CASES["vpermi2wz"], {1: IDX_W, 2: TBL1_W, 3: TBL_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xB007, 0, 0xB005]
                                                    + [0] * 5))
            with self.subTest(mod=mod.__name__, op="mem-mw-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x75, 0x48, 0x01],
                        {1: IDX_W, 2: TBL1_W}, {0: 0x1000}, {0x1010: TBL_W},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xB007, 0, 0xB005]
                                                    + [0] * 5))
            with self.subTest(mod=mod.__name__, op="mem-mb"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x75, 0x48, 0xFF],
                        {1: IDX_B, 2: TBL1_B}, {0: 0x1000}, {0x0FF0: TBL_B},
                        k={1: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xBF] + list(range(30, 16, -1)) + [0xB0]))
            with self.subTest(mod=mod.__name__, op="alias-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x75, 0xD3],
                        {2: IDX_B, 3: TBL_B}, k={3: 0x8001})
                self.assertEqual(m.xmm[2],
                                 pack(8, [0xBF] + list(range(30, 16, -1))
                                      + [0xB0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermi2b"], {1: IDX_B, 2: TBL1_B, 3: TBL_B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD_B)
            with self.subTest(mod=mod.__name__, op="index-high-bits"):
                m = run(mod, CASES["vpermi2b"],
                        {1: pack(8, [0xF3] * 16), 2: TBL1_B, 3: TBL_B},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, [0xB3] * 16))
                m = run(mod, CASES["vpermi2w"],
                        {1: pack(16, [0xFFF9] * 8), 2: TBL1_W, 3: TBL_W},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [0xB001] * 8))
                # Table-select boundary: index 15 is the
                # last first-table byte, 16 the first
                # second-table byte; word 7 / 8 likewise.
                for idx, want in ((0x0F, 0xAF), (0x10, 0xB0),
                                  (0xE5, 0xA5)):
                    m = run(mod, CASES["vpermi2b"],
                            {1: pack(8, [idx] * 16), 2: TBL1_B,
                             3: TBL_B}, k={3: 0xFFFF})
                    self.assertEqual(m.xmm[1], pack(8, [want] * 16))
                for idx, want in ((7, 0xA007), (8, 0xB000)):
                    m = run(mod, CASES["vpermi2w"],
                            {1: pack(16, [idx] * 8), 2: TBL1_W,
                             3: TBL_W}, k={3: 0xFF})
                    self.assertEqual(m.xmm[1], pack(16, [want] * 8))


if __name__ == "__main__":
    unittest.main()
