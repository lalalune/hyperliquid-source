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


# vpsllvw xmm1{k3}, xmm2, xmm3 (+{z})
CASES = {"vpsllvw": [0x62, 0xF2, 0xED, 0x0B, 0x12, 0xCB],
         "vpsllvwz": [0x62, 0xF2, 0xED, 0x8B, 0x12, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000, 0xA111, 0xA222, 0xA333,
             0xA444, 0xA555, 0xA666, 0xA777])
S1 = packw([0x8001, 0x0001, 0xFFFF, 0x1234,
            0x00FF, 0x8000, 0x7FFF, 0x0002])
CNT = packw([0, 1, 3, 15, 16, 255, 0x8001, 8])
MASK = 0xB4
MERGE = [0xA000, 0xA111, 0xFFF8, 0xA333,
         0x0000, 0x0000, 0xA666, 0x0200]
ZERO = [0, 0, 0xFFF8, 0, 0, 0, 0, 0x0200]
FULL = [0x8001, 0x0002, 0xFFF8, 0, 0, 0, 0, 0x0200]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpsllvw")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x12, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsllvw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x09, 0x12, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsllvw", "m", -16, 2 | (1 << 8)))
                # dest xmm9, source xmm10,
                # counts xmm11 (R/B extension)
                row = dec(mod, [0x62, 0x52, 0xAD, 0x0B, 0x12, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (3 << 8)))
                # aaa=0 unmasked (+{z}), 256/512-bit,
                # broadcast b=1 (reg and mem), V'
                # cleared (source above xmm15),
                # wrong pp (none/F3/F2), U=0, W=0,
                # wrong mm (0F/0F3A/none), wrong
                # opcode (10 vpsrlvw, 11 vpsravw,
                # 47 vpsllvq), R' cleared (dest
                # above xmm15), reserved P0 bits,
                # counts source above xmm15.
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x2B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x4B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1B, 0x12, 0x00],
                            [0x62, 0xF2, 0xED, 0x03, 0x12, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x47, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xFA, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xF6, 0xED, 0x0B, 0x12, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0B, 0x12, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a000..a777,
            # source 8001 0001 ffff 1234 00ff
            # 8000 7fff 0002, counts 0 1 3 15
            # 16 255 8001 8, mask 0xb4 unless
            # noted.
            cases = [
                ("merge", CASES["vpsllvw"], MASK, MERGE),
                ("zero", CASES["vpsllvwz"], MASK, ZERO),
                ("full", CASES["vpsllvw"], 0xFF, FULL),
                ("mask0", CASES["vpsllvw"], 0,
                 [0xA000, 0xA111, 0xA222, 0xA333,
                  0xA444, 0xA555, 0xA666, 0xA777]),
                ("mask0-z", CASES["vpsllvwz"], 0, [0] * 8),
                ("mask-ffff", CASES["vpsllvw"], 0xFFFF, FULL),
            ]
            for name, raw, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: S1, 3: CNT}, k={3: mask})
                    self.assertEqual(m.xmm[1], packw(expect))
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x12, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: CNT}, k={7: MASK})
                self.assertEqual(m.xmm[1], packw(ZERO))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x09, 0x12, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: CNT}, k={1: MASK})
                self.assertEqual(m.xmm[1], packw(MERGE))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                # vpsllvw xmm2{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x12, 0xD3],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[2], packw(
                    [0x8001, 0x0001, 0xFFF8, 0x1234,
                     0x0000, 0x0000, 0x7FFF, 0x0200]))
            with self.subTest(mod=mod.__name__, op="alias-counts"):
                # vpsllvw xmm3{k3}, xmm2, xmm3
                m = run(mod, [0x62, 0xF2, 0xED, 0x0B, 0x12, 0xDB],
                        {2: S1, 3: CNT}, k={3: MASK})
                self.assertEqual(m.xmm[3], packw(
                    [0x0000, 0x0001, 0xFFF8, 0x000F,
                     0x0000, 0x0000, 0x8001, 0x0200]))


if __name__ == "__main__":
    unittest.main()
