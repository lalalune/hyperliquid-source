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


# vpmullw xmm1{k3}, xmm2, xmm3 and {z} form
CASES = {"vpmullw": [0x62, 0xF1, 0x6D, 0x0B, 0xD5, 0xCB],
         "vpmullwz": [0x62, 0xF1, 0x6D, 0x8B, 0xD5, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(16, [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7])
SRC1 = pack(16, [2, -3, 0x4000, -1, 0x7FFF, -32768, 100, -100])
SRC2 = pack(16, [3, 4, 4, -5, 2, -1, -200, 200])
PROD = [6, 0xFFF4, 0, 5, 0xFFFE, 0x8000, 0xB1E0, 0xB1E0]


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xD5, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmullw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xD5, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmullw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F38, 0F3A,
                # none), wrong opcode (incl 0F38
                # 40 pmulld form), dest above
                # xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xD5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xD5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/VL vectors (mask
            # 0xA5 = lanes 0,2,5,7): merging
            # 0006,a1,0000,a3,a4,8000,a6,b1e0;
            # zeroing 0006,0,0000,0,0,8000,0,b1e0.
            with self.subTest(mod=mod.__name__, op="vpmullw"):
                m = run(mod, CASES["vpmullw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xA5})
                self.assertEqual(m.xmm[1], pack(16, [
                    6, 0xA1, 0, 0xA3, 0xA4, 0x8000, 0xA6, 0xB1E0]))
            with self.subTest(mod=mod.__name__, op="vpmullwz"):
                m = run(mod, CASES["vpmullwz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xA5})
                self.assertEqual(m.xmm[1], pack(16, [
                    6, 0, 0, 0, 0, 0x8000, 0, 0xB1E0]))
            with self.subTest(mod=mod.__name__, op="all-lanes"):
                m = run(mod, CASES["vpmullw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, PROD))
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xD5, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0xA5})
                self.assertEqual(m.xmm[1], pack(16, [
                    6, 0, 0, 0, 0, 0x8000, 0, 0xB1E0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xD5, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, PROD))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # dest xmm3 = second source, mask 0xA5
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xD5, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5})
                self.assertEqual(m.xmm[3], pack(16, [
                    6, 4, 0, 0xFFFB, 2, 0x8000, 0xFF38, 0xB1E0]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                # dest xmm2 = first source, mask 0xA5
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xD5, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5})
                self.assertEqual(m.xmm[2], pack(16, [
                    6, 0xFFFD, 0, 0xFFFF, 0x7FFF, 0x8000, 100, 0xB1E0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmullw"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpmullwz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)

if __name__ == "__main__":
    unittest.main()
