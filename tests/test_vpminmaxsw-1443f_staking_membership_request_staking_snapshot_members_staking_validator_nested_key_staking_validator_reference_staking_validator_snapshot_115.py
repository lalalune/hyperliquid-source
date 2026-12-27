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


# vpminsw/vpmaxsw xmm1{k3}, xmm2, xmm3, {z} forms
CASES = {"vpminsw": [0x62, 0xF1, 0x6D, 0x0B, 0xEA, 0xCB],
         "vpminswz": [0x62, 0xF1, 0x6D, 0x8B, 0xEA, 0xCB],
         "vpmaxsw": [0x62, 0xF1, 0x6D, 0x0B, 0xEE, 0xCB],
         "vpmaxswz": [0x62, 0xF1, 0x6D, 0x8B, 0xEE, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(16, [0xA0A0] * 8)
# Signed word lanes, native-verified:
# SRC1 = -5, 32767, -32768, 0, 100, -100, 7, -1
# SRC2 = 3, -1, 32767, -1, 99, -101, 7, 1
SRC1 = pack(16, [0xFFFB, 0x7FFF, 0x8000, 0,
                 100, 0xFF9C, 7, 0xFFFF])
SRC2 = pack(16, [3, 0xFFFF, 0x7FFF, 0xFFFF,
                 99, 0xFF9B, 7, 1])
MIN = [0xFFFB, 0xFFFF, 0x8000, 0xFFFF,
       99, 0xFF9B, 7, 0xFFFF]
MAX = [3, 0x7FFF, 0x7FFF, 0,
       100, 0xFF9C, 7, 1]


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xEE, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaxsw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEA, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpminsw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F38, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xEA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xEA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xEE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xEA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xEE, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xEA, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xEE, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xEA, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xEA, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xEE, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xEA, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xEE, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xEA, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="min-merge-k55"):
                m = run(mod, CASES["vpminsw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(16, [
                    MIN[0], 0xA0A0, MIN[2], 0xA0A0,
                    MIN[4], 0xA0A0, MIN[6], 0xA0A0]))
            with self.subTest(mod=mod.__name__, op="max-zero-k55"):
                m = run(mod, CASES["vpmaxswz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(16, [
                    MAX[0], 0, MAX[2], 0, MAX[4], 0, MAX[6], 0]))
            with self.subTest(mod=mod.__name__, op="min-merge-kAA"):
                m = run(mod, CASES["vpminsw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xAA})
                self.assertEqual(m.xmm[1], pack(16, [
                    0xA0A0, MIN[1], 0xA0A0, MIN[3],
                    0xA0A0, MIN[5], 0xA0A0, MIN[7]]))
            with self.subTest(mod=mod.__name__, op="max-merge-kFF"):
                m = run(mod, CASES["vpmaxsw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, MAX))
            with self.subTest(mod=mod.__name__, op="min-zero-kFF"):
                m = run(mod, CASES["vpminswz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, MIN))
            with self.subTest(mod=mod.__name__, op="mem-max-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xEE, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0xAA})
                self.assertEqual(m.xmm[1], pack(16, [
                    0, MAX[1], 0, MAX[3], 0, MAX[5], 0, MAX[7]]))
            with self.subTest(mod=mod.__name__, op="mem-min-negdisp-k1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEA, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, MIN))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEA, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x55})
                self.assertEqual(m.xmm[3], pack(16, [
                    MIN[0], 0xFFFF, MIN[2], 0xFFFF,
                    MIN[4], 0xFF9B, MIN[6], 1]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEA, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x55})
                self.assertEqual(m.xmm[2], pack(16, [
                    MIN[0], 0x7FFF, MIN[2], 0,
                    MIN[4], 0xFF9C, MIN[6], 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpminsw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpmaxswz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
