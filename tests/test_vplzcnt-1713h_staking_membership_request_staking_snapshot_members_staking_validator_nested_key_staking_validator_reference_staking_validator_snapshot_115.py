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


# vplzcntd/vplzcntq xmm1{k3}, xmm2 / {z}
CASES = {"vplzcntd": [0x62, 0xF2, 0x7D, 0x0B, 0x44, 0xCA],
         "vplzcntdz": [0x62, 0xF2, 0x7D, 0x8B, 0x44, 0xCA],
         "vplzcntq": [0x62, 0xF2, 0xFD, 0x0B, 0x44, 0xCA],
         "vplzcntqz": [0x62, 0xF2, 0xFD, 0x8B, 0x44, 0xCA]}


def pack(lanes, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack([11, 22, 33, 44], 32)
OLDQ = pack([111, 222], 64)
SRCD = pack([0x00010000, 0x80000000, 1, 0], 32)
SRCQ = pack([0x0001000000000000, 0], 64)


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
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x8F, 0x44, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vplzcntd", "m", 16,
                                  (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x09, 0x44, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vplzcntq", "m", -16, 1 << 8))
                # aaa=0, vvvv!=1111, wrong pp,
                # U=0, 256/512-bit, broadcast,
                # V' cleared, wrong mm, wrong
                # opcode, dest/source above xmm15.
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0xED, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x79, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0xF9, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x2B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x03, 0x44, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0B, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x45, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0B, 0x44, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0B, 0x44, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (AVX512CD/VL).
            with self.subTest(mod=mod.__name__, op="d-merge"):
                m = run(mod, CASES["vplzcntd"], {1: OLD, 2: SRCD}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack([11, 0, 33, 32], 32))
            with self.subTest(mod=mod.__name__, op="d-zero"):
                m = run(mod, CASES["vplzcntdz"], {1: OLD, 2: SRCD}, k={3: 0xA})
                self.assertEqual(m.xmm[1], pack([0, 0, 0, 32], 32))
            with self.subTest(mod=mod.__name__, op="d-full"):
                m = run(mod, CASES["vplzcntd"], {1: OLD, 2: SRCD}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([15, 0, 31, 32], 32))
            with self.subTest(mod=mod.__name__, op="q-merge"):
                m = run(mod, CASES["vplzcntq"], {1: OLDQ, 2: SRCQ}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack([111, 64], 64))
            with self.subTest(mod=mod.__name__, op="q-zero"):
                m = run(mod, CASES["vplzcntqz"], {1: OLDQ, 2: SRCQ}, k={3: 0x2})
                self.assertEqual(m.xmm[1], pack([0, 64], 64))
            with self.subTest(mod=mod.__name__, op="q-full"):
                m = run(mod, CASES["vplzcntq"], {1: OLDQ, 2: SRCQ}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack([15, 64], 64))
            with self.subTest(mod=mod.__name__, op="mem-d-k7z"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8F, 0x44, 0x48, 0x01],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRCD}, k={7: 0xF})
                self.assertEqual(m.xmm[1], pack([15, 0, 31, 32], 32))
            with self.subTest(mod=mod.__name__, op="mem-q-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xFD, 0x09, 0x44, 0x48, 0xFF],
                        {1: OLDQ}, {0: 0x1000}, {0x0FF0: SRCQ}, k={1: 0x3})
                self.assertEqual(m.xmm[1], pack([15, 64], 64))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x44, 0xD2],
                        {2: SRCD}, k={3: 0xA})
                self.assertEqual(m.xmm[2], pack([0x00010000, 0, 1, 32], 32))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vplzcntd"], {1: OLD, 2: SRCD}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vplzcntdz"], {1: OLD, 2: SRCD}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
