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


# vpmulld/vpmullq xmm1{k3}, xmm2, xmm3 and {z} forms; W selects d/q
CASES = {"vpmulld": [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xCB],
         "vpmulldz": [0x62, 0xF2, 0x6D, 0x8B, 0x40, 0xCB],
         "vpmullq": [0x62, 0xF2, 0xED, 0x0B, 0x40, 0xCB],
         "vpmullqz": [0x62, 0xF2, 0xED, 0x8B, 0x40, 0xCB]}


def pack(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


def packq(lanes):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(lanes))


OLD = pack([0xA0, 0xA1, 0xA2, 0xA3])
SRC1D = pack([3, 0x10000, 0xFFFFFFFF, 7])
SRC2D = pack([5, 0x10000, 2, 0x12345678])
PRODD = pack([0xF, 0, 0xFFFFFFFE, 0x7F6E5D48])
SRC1Q = packq([0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0])
SRC2Q = packq([2, 3])
PRODQ = packq([0xFFFFFFFFFFFFFFFE, 0x369D0369D0369CD0])
OLDQ_HI = 0x000000A3000000A2
OLDQ_LO = 0x000000A1000000A0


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
                # W cross-check: same bytes, W=0 is
                # vpmulld and W=1 is vpmullq.
                self.assertEqual(dec(mod, CASES["vpmulld"]).op,
                                 "vpmulld")
                self.assertEqual(dec(mod, CASES["vpmullq"]).op,
                                 "vpmullq")
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x40, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpmullq", "m", -16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmulld", "m", 16, 2 | (3 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared (source1
                # above xmm15), wrong pp (none, F3,
                # F2), U=0, wrong mm (0F, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), source2 above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x40, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x40, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors.
            with self.subTest(mod=mod.__name__, op="d-merge-mask5"):
                m = run(mod, CASES["vpmulld"], {1: OLD, 2: SRC1D, 3: SRC2D}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0xF, 0xA1, 0xFFFFFFFE, 0xA3]))
            with self.subTest(mod=mod.__name__, op="d-zero-mask5"):
                m = run(mod, CASES["vpmulldz"], {1: OLD, 2: SRC1D, 3: SRC2D}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0xF, 0, 0xFFFFFFFE, 0]))
            with self.subTest(mod=mod.__name__, op="d-full"):
                m = run(mod, CASES["vpmulld"], {1: OLD, 2: SRC1D, 3: SRC2D}, k={3: 0xF})
                self.assertEqual(m.xmm[1], PRODD)
            with self.subTest(mod=mod.__name__, op="q-full"):
                m = run(mod, CASES["vpmullq"], {1: OLD, 2: SRC1Q, 3: SRC2Q}, k={3: 0x3})
                self.assertEqual(m.xmm[1], PRODQ)
            with self.subTest(mod=mod.__name__, op="q-merge-mask1"):
                m = run(mod, CASES["vpmullq"], {1: OLD, 2: SRC1Q, 3: SRC2Q}, k={3: 0x1})
                self.assertEqual(m.xmm[1], packq([0xFFFFFFFFFFFFFFFE, OLDQ_HI]))
            with self.subTest(mod=mod.__name__, op="q-zero-mask1"):
                m = run(mod, CASES["vpmullqz"], {1: OLD, 2: SRC1Q, 3: SRC2Q}, k={3: 0x1})
                self.assertEqual(m.xmm[1], packq([0xFFFFFFFFFFFFFFFE, 0]))
            with self.subTest(mod=mod.__name__, op="q-merge-mask2"):
                m = run(mod, CASES["vpmullq"], {1: OLD, 2: SRC1Q, 3: SRC2Q}, k={3: 0x2})
                self.assertEqual(m.xmm[1], packq([OLDQ_LO, 0x369D0369D0369CD0]))
            with self.subTest(mod=mod.__name__, op="d-mem"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0x48, 0x01],
                        {1: OLD, 2: SRC1D}, {0: 0x1000}, {0x1010: SRC2D}, k={3: 0xF})
                self.assertEqual(m.xmm[1], PRODD)
            with self.subTest(mod=mod.__name__, op="q-mem-z-k7"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x40, 0x48, 0xFF],
                        {1: OLD, 2: SRC1Q}, {0: 0x1000}, {0x0FF0: SRC2Q}, k={7: 0x1})
                self.assertEqual(m.xmm[1], packq([0xFFFFFFFFFFFFFFFE, 0]))
            with self.subTest(mod=mod.__name__, op="d-alias-source1"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xD3],
                        {2: SRC1D, 3: SRC2D}, k={3: 0x5})
                self.assertEqual(m.xmm[2], pack([0xF, 0x10000, 0xFFFFFFFE, 7]))
            with self.subTest(mod=mod.__name__, op="d-alias-source2"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x40, 0xC9],
                        {1: SRC2D, 2: SRC1D}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([0xF, 0x10000, 0xFFFFFFFE, 0x12345678]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmulld"], {1: OLD, 2: SRC1D, 3: SRC2D}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpmullqz"], {1: OLD, 2: SRC1Q, 3: SRC2Q}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
