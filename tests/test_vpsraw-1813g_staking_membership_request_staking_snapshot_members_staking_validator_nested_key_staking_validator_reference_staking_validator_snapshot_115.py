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


# vpsraw xmm1{k3}, xmm2, 3 (+{z}); imm16 k1 form
CASES = {"vpsraw": [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xE2, 0x03],
         "vpsrawz": [0x62, 0xF1, 0x75, 0x8B, 0x71, 0xE2, 0x03],
         "vpsraw16": [0x62, 0xF1, 0x75, 0x09, 0x71, 0xE2, 0x10]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000, 0xA111, 0xA222, 0xA333,
             0xA444, 0xA555, 0xA666, 0xA777])
S1 = packw([0x8001, 0x0001, 0xFFFF, 0x1234,
            0x00FF, 0x8000, 0x7FFF, 0x0002])
MASK = 0xB4


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpsraw")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    imm = 16 if name.endswith("16") else 3
                    aaa = 1 if name.endswith("16") else 3
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2),
                                      imm | (aaa << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x75, 0x8F, 0x71, 0x60, 0x01, 0x03])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsraw", "m", 16,
                                  3 | (7 << 8) | (1 << 16), 8))
                row = dec(mod, [0x62, 0xF1, 0x75, 0x09, 0x71, 0x60, 0xFF, 0x03])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsraw", "m", -16, 3 | (1 << 8)))
                row = dec(mod, [0x62, 0xF1, 0x05, 0x0B, 0x71, 0xE2, 0x03])
                self.assertEqual(row.a, ("x", 15))
                # aaa=0 unmasked (+{z}), 256/512-bit,
                # broadcast b=1 (reg and mem), V'
                # cleared (dest xmm18), wrong pp
                # (none/F3/F2), U=0, W=1, wrong mm
                # (0F38/0F3A/none), wrong opcode
                # (72/73 imm shifts), ModRM reg /2
                # vpsrlw, /6 vpsllw, /0, R or R'
                # cleared, source above xmm15.
                for raw in ([0x62, 0xF1, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x88, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x2B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x4B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x1B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x1B, 0x71, 0x60, 0x01, 0x03],
                            [0x62, 0xF1, 0x75, 0x03, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x74, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x76, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x77, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x71, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0xF5, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF2, 0x75, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF3, 0x75, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF0, 0x75, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x0B, 0x72, 0xF2, 0x03],
                            [0x62, 0xF1, 0x75, 0x0B, 0x73, 0xF2, 0x03],
                            [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xD2, 0x03],
                            [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xF2, 0x03],
                            [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xC2, 0x03],
                            [0x62, 0x71, 0x75, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xE1, 0x75, 0x0B, 0x71, 0xE2, 0x03],
                            [0x62, 0xB1, 0x75, 0x0B, 0x71, 0xE2, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: old a000..a777,
            # source 8001 0001 ffff 1234 00ff
            # 8000 7fff 0002, mask 0xb4 unless
            # noted.
            cases = [
                ("imm3", CASES["vpsraw"], MASK,
                 [0xA000, 0xA111, 0xFFFF, 0xA333,
                  0x001F, 0xF000, 0xA666, 0x0000]),
                ("imm3-z", CASES["vpsrawz"], MASK,
                 [0, 0, 0xFFFF, 0, 0x001F, 0xF000, 0, 0]),
                ("imm0-full",
                 [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xE2, 0x00], 0xFF,
                 [0x8001, 0x0001, 0xFFFF, 0x1234,
                  0x00FF, 0x8000, 0x7FFF, 0x0002]),
                ("imm15-full",
                 [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xE2, 0x0F], 0xFF,
                 [0xFFFF, 0, 0xFFFF, 0,
                  0, 0xFFFF, 0, 0]),
                ("imm16-full", CASES["vpsraw16"], 0xFF,
                 [0xFFFF, 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0]),
                ("imm255-full",
                 [0x62, 0xF1, 0x75, 0x0B, 0x71, 0xE2, 0xFF], 0xFF,
                 [0xFFFF, 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0]),
                ("imm3-mask0", CASES["vpsraw"], 0,
                 [0xA000, 0xA111, 0xA222, 0xA333,
                  0xA444, 0xA555, 0xA666, 0xA777]),
                ("imm3-mask0-z", CASES["vpsrawz"], 0, [0] * 8),
                ("imm3-mask-ffff", CASES["vpsraw"], 0xFFFF,
                 [0xF000, 0x0000, 0xFFFF, 0x0246,
                  0x001F, 0xF000, 0x0FFF, 0x0000]),
            ]
            for name, raw, mask, expect in cases:
                with self.subTest(mod=mod.__name__, op=name):
                    kreg = 1 if name == "imm16-full" else 3
                    m = run(mod, raw, {1: OLD, 2: S1}, k={kreg: mask})
                    self.assertEqual(m.xmm[1], packw(expect))
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x8F, 0x71, 0x60, 0x01, 0x03],
                        {1: OLD}, {0: 0x1000}, {0x1010: S1}, k={7: MASK})
                self.assertEqual(m.xmm[1], packw(
                    [0, 0, 0xFFFF, 0, 0x001F, 0xF000, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x75, 0x09, 0x71, 0x60, 0xFF, 0x03],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: S1}, k={1: MASK})
                self.assertEqual(m.xmm[1], packw(
                    [0xA000, 0xA111, 0xFFFF, 0xA333,
                     0x001F, 0xF000, 0xA666, 0x0000]))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                # vpsraw xmm2{k3}, xmm2, 3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x71, 0xE2, 0x03],
                        {2: S1}, k={3: MASK})
                self.assertEqual(m.xmm[2], packw(
                    [0x8001, 0x0001, 0xFFFF, 0x1234,
                     0x001F, 0xF000, 0x7FFF, 0x0000]))


if __name__ == "__main__":
    unittest.main()
