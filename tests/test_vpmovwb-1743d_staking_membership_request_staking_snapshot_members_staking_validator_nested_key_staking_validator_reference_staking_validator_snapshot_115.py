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


# vpmovwb xmm1{k3}, xmm2, plain and {z}
CASES = {"vpmovwb": [0x62, 0xF2, 0x7E, 0x0B, 0x30, 0xD1],
         "vpmovwbz": [0x62, 0xF2, 0x7E, 0x8B, 0x30, 0xD1]}


def packb(lanes):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(lanes))


OLD = packb([0xA0 + i for i in range(16)])
SRC = packb([b for i in range(8) for b in (0x30 + i, 0x5A)])
MASK = 0xB4A5
MERGE_A5 = packb([0x30, 0xA1, 0x32, 0xA3, 0xA4, 0x35, 0xA6, 0x37,
                  0, 0, 0, 0, 0, 0, 0, 0])
ZERO_A5 = packb([0x30, 0, 0x32, 0, 0, 0x35, 0, 0x37,
                 0, 0, 0, 0, 0, 0, 0])
MERGE_0 = packb([0xA0 + i for i in range(8)] + [0] * 8)
ZERO_FF = packb([0x30 + i for i in range(8)] + [0] * 8)
ALIAS_A5 = packb([0x30, 0x5A, 0x32, 0x5A, 0x32, 0x35, 0x33, 0x37,
                  0, 0, 0, 0, 0, 0, 0, 0])
MEMOLD = packb([0xC0 + i for i in range(16)])
MEM_A5 = bytes([0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
                0x30, 0xC9, 0x32, 0xCB, 0xCC, 0x35, 0xCE, 0x37])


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
                                     (("x", 1), ("x", 2),
                                      (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x0B, 0x30, 0x50, 0x01])
                self.assertEqual((row.op, row.a[0], row.a[4], row.b, row.cc, row.size),
                                 ("vpmovwb", "m", 8, ("x", 2), 3 << 8, 7))
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x09, 0x30, 0x50, 0xFF])
                self.assertEqual((row.op, row.a[0], row.a[4], row.cc),
                                 ("vpmovwb", "m", -8, 1 << 8))
                # aaa=0 unmasked (plain and z,
                # z is #UD), z with memory
                # dest (#UD), W=1 (#UD),
                # vvvv!=1111 (#UD), V' cleared
                # (#UD), b=1 reg/mem (#UD),
                # 256-bit, 512-bit, L'L=11
                # (#UD), wrong pp (66 is
                # vpmovzxbw, F2/none #UD), U=0
                # (#UD), wrong mm (0F, 0F3A,
                # none, #UD), wrong opcode
                # (31 is another op, 2F #UD),
                # dest above xmm15 (X cleared),
                # source above xmm15 (R' or R
                # cleared).
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x8B, 0x30, 0x50, 0x01],
                            [0x62, 0xF2, 0xFE, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x76, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x03, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x1B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x1B, 0x30, 0x50, 0x01],
                            [0x62, 0xF2, 0x7E, 0x2B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x4B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x6B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF0, 0x7E, 0x0B, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0B, 0x31, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0B, 0x2F, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x0B, 0x30, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x0B, 0x30, 0xD1],
                            [0x62, 0x62, 0x7E, 0x0B, 0x30, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (mask
            # 0xb4a5 in k3 uses byte mask
            # bits 0-7 = 0xa5; old bytes
            # a0..af, source words
            # 0x5a30..0x5a37).
            with self.subTest(mod=mod.__name__, op="wb-merge"):
                m = run(mod, CASES["vpmovwb"], {1: OLD, 2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE_A5)
            with self.subTest(mod=mod.__name__, op="wb-zero"):
                m = run(mod, CASES["vpmovwbz"], {1: OLD, 2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO_A5)
            with self.subTest(mod=mod.__name__, op="wb-merge-mask0"):
                m = run(mod, CASES["vpmovwb"], {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], MERGE_0)
            with self.subTest(mod=mod.__name__, op="wb-zero-mask0"):
                m = run(mod, CASES["vpmovwbz"], {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="wb-full"):
                m = run(mod, CASES["vpmovwbz"], {1: OLD, 2: SRC}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], ZERO_FF)
            with self.subTest(mod=mod.__name__, op="wb-alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x0B, 0x30, 0xD2],
                        {2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[2], ALIAS_A5)
            with self.subTest(mod=mod.__name__, op="wb-mem"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x0B, 0x30, 0x50, 0x01],
                        {2: SRC}, {0: 0x1000}, {0x1000: MEMOLD}, k={3: MASK})
                self.assertEqual(m.memory.bytes_at(0x1000, 16), MEM_A5)
            with self.subTest(mod=mod.__name__, op="wb-mem-mask0"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x0B, 0x30, 0x50, 0x01],
                        {2: SRC}, {0: 0x1000}, {0x1000: MEMOLD}, k={3: 0})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 bytes(0xC0 + i for i in range(16)))
            with self.subTest(mod=mod.__name__, op="wb-mem-negdisp-k1"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x09, 0x30, 0x50, 0xFF],
                        {2: SRC}, {0: 0x1008}, {0x1000: MEMOLD}, k={1: MASK})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 bytes([0x30, 0xC1, 0x32, 0xC3, 0xC4, 0x35,
                                        0xC6, 0x37] +
                                       [0xC8 + i for i in range(8)]))

if __name__ == "__main__":
    unittest.main()
