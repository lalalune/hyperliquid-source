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


# vpackuswb xmm1{k3}, xmm2, xmm3 and {z} form
CASES = {"vpackuswb": [0x62, 0xF1, 0x6D, 0x0B, 0x67, 0xCB],
         "vpackuswbz": [0x62, 0xF1, 0x6D, 0x8B, 0x67, 0xCB]}


def packw(words):
    return sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words))


def packb(bs):
    return sum(b << (8 * i) for i, b in enumerate(bs))


OLD = packb([0xA0] * 16)
# Native vectors: first words
# -1,0,1,127,128,255,256,32767 pack to
# 00,00,01,7f,80,ff,ff,ff; second words
# -32768,-128,2,100,200,254,300,1000 pack
# to 00,00,02,64,c8,fe,ff,ff.
SRC1 = packw([-1, 0, 1, 127, 128, 255, 256, 32767])
SRC2 = packw([-32768, -128, 2, 100, 200, 254, 300, 1000])
FULL = packb([0, 0, 1, 127, 128, 255, 255, 255,
              0, 0, 2, 100, 200, 254, 255, 255])
# mask 0x5A5A native: merging / zeroing
MERGE = packb([0xA0, 0, 0xA0, 127, 128, 0xA0, 255, 0xA0,
               0xA0, 0, 0xA0, 100, 200, 0xA0, 255, 0xA0])
ZERO = packb([0, 0, 0, 127, 128, 0, 255, 0,
              0, 0, 0, 100, 200, 0, 255, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpackuswb")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x67, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpackuswb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0x67, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpackuswb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # W=1, U=0, wrong mm (0F3A, 0F,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x67, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0x67, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0x67, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="full"):
                m = run(mod, CASES["vpackuswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpackuswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpackuswbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="extremes"):
                m = run(mod, CASES["vpackuswb"],
                        {1: OLD,
                         2: packw([-32768, -256, -255, -2, 254, 255, 256, 32767]),
                         3: packw([0, 1, 127, 128, 129, 253, 300, -1])},
                        k={3: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 packb([0, 0, 0, 0, 254, 255, 255, 255,
                                        0, 1, 127, 128, 129, 253, 255, 0]))
            with self.subTest(mod=mod.__name__, op="mem-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x67, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5A5A})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0x67, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], FULL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # dest xmm3, old dest = SRC2 words
                # as bytes; mask low byte only
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x67, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x0001})
                self.assertEqual(m.xmm[3] & 0xFF, 0)
                self.assertEqual(m.xmm[3] >> 8, SRC2 >> 8)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x67, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x8000})
                self.assertEqual(m.xmm[2] >> 120, 255)
                self.assertEqual(m.xmm[2] & ((1 << 120) - 1),
                                 SRC1 & ((1 << 120) - 1))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpackuswb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
