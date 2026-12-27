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


# vpermb/vpermw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpermb": [0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xCB],
         "vpermw": [0x62, 0xF2, 0xED, 0x0B, 0x8D, 0xCB],
         "vpermbz": [0x62, 0xF2, 0x6D, 0x8B, 0x8D, 0xCB],
         "vpermwz": [0x62, 0xF2, 0xED, 0x8B, 0x8D, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


IDX_B = pack(8, list(range(15, -1, -1)))
TBL_B = pack(8, [0xA0 + i for i in range(16)])
IDX_W = pack(16, list(range(7, -1, -1)))
TBL_W = pack(16, [0xA000 + i for i in range(8)])
OLD_B = pack(8, [0x55] * 16)
OLD_W = pack(16, [0x5555] * 8)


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
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x8D, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x8D, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpermb", "m", -16, 2 | (1 << 8)))
                # aaa=0 (unmasked, separate form), 256-bit,
                # broadcast, V' cleared, wrong pp, U=0,
                # wrong mm, dest above xmm15 (R'
                # cleared), table above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x8D, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x8D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512VBMI/BW/VL vectors.
            with self.subTest(mod=mod.__name__, op="vpermb"):
                m = run(mod, CASES["vpermb"], {1: OLD_B, 2: IDX_B, 3: TBL_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xAF] + [0x55] * 14 + [0xA0]))
            with self.subTest(mod=mod.__name__, op="vpermbz"):
                m = run(mod, CASES["vpermbz"], {1: OLD_B, 2: IDX_B, 3: TBL_B},
                        k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0xAF] + [0] * 14 + [0xA0]))
            with self.subTest(mod=mod.__name__, op="vpermw"):
                m = run(mod, CASES["vpermw"], {1: OLD_W, 2: IDX_W, 3: TBL_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xA007, 0x5555, 0xA005]
                                                    + [0x5555] * 5))
            with self.subTest(mod=mod.__name__, op="vpermwz"):
                m = run(mod, CASES["vpermwz"], {1: OLD_W, 2: IDX_W, 3: TBL_W},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xA007, 0, 0xA005]
                                                    + [0] * 5))
            with self.subTest(mod=mod.__name__, op="mem-mw-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x8D, 0x48, 0x01],
                        {1: OLD_W, 2: IDX_W}, {0: 0x1000}, {0x1010: TBL_W},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(16, [0xA007, 0, 0xA005]
                                                    + [0] * 5))
            with self.subTest(mod=mod.__name__, op="mem-mb"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x8D, 0x48, 0xFF],
                        {1: OLD_B, 2: IDX_B}, {0: 0x1000}, {0x0FF0: TBL_B},
                        k={1: 0x8001})
                self.assertEqual(m.xmm[1],
                                 pack(8, [0xAF] + [0x55] * 14 + [0xA0]))
            with self.subTest(mod=mod.__name__, op="alias-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x8D, 0xD3],
                        {2: IDX_B, 3: TBL_B}, k={3: 0x8001})
                self.assertEqual(m.xmm[2],
                                 pack(8, [0xAF] + list(range(14, 0, -1))
                                      + [0xA0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpermb"], {1: OLD_B, 2: IDX_B, 3: TBL_B},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD_B)
            with self.subTest(mod=mod.__name__, op="index-high-bits"):
                m = run(mod, CASES["vpermb"],
                        {1: OLD_B, 2: pack(8, [0xF3] * 16), 3: TBL_B},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, [0xA3] * 16))
                m = run(mod, CASES["vpermw"],
                        {1: OLD_W, 2: pack(16, [0xFFF9] * 8), 3: TBL_W},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [0xA001] * 8))


if __name__ == "__main__":
    unittest.main()
