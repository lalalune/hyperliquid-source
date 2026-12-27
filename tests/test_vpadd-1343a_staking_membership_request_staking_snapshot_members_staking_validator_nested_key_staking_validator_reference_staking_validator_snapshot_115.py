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


# vpaddd/vpaddq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpaddd": [0x62, 0xF1, 0x6D, 0x0B, 0xFE, 0xCB],
         "vpaddq": [0x62, 0xF1, 0xED, 0x0B, 0xD4, 0xCB],
         "vpadddz": [0x62, 0xF1, 0x6D, 0x8B, 0xFE, 0xCB],
         "vpaddqz": [0x62, 0xF1, 0xED, 0x8B, 0xD4, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# Dwords: first 16,-5,18,19; second
# 32,33,-15,35; wrapping sums 48,28,3,54.
SRC1 = pack(32, [0x10, 0xFFFFFFFB, 0x12, 0x13])
SRC2 = pack(32, [0x20, 0x21, 0xFFFFFFF1, 0x23])
QOLD = pack(64, [0xA0, 0xA1])
QSRC1 = pack(64, [0xFFFFFFFFFFFFFFFB, 0x12])
QSRC2 = pack(64, [0x20, 0xFFFFFFFFFFFFFFF1])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFE, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFE, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddd", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp
                # (F3, none), U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode, FE with
                # W=1, D4 with W=0, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xD4, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xFE, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xFE, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Wrapping-add vectors (native-
            # verified extremes below): dword
            # first 16,-5,18,19, second
            # 32,33,-15,35, sums 48,28,3,54,
            # old dest a0..a3; qword first
            # -5,18, second 32,-15, sums 27,3.
            with self.subTest(mod=mod.__name__, op="vpaddd"):
                m = run(mod, CASES["vpaddd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x30, 0xA1, 0x03, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpadddz"):
                m = run(mod, CASES["vpadddz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x30, 0, 0x03, 0]))
            with self.subTest(mod=mod.__name__, op="vpaddq"):
                m = run(mod, CASES["vpaddq"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x1B, 0xA1]))
            with self.subTest(mod=mod.__name__, op="vpaddqz"):
                m = run(mod, CASES["vpaddqz"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x1B, 0]))
            with self.subTest(mod=mod.__name__, op="vpaddd-extremes"):
                m = run(mod, CASES["vpaddd"],
                        {1: OLD,
                         2: pack(32, [0x7FFFFFFF, 5, 0xFFFFFFFF,
                                      0x80000000]),
                         3: pack(32, [1, 0xFFFFFFFC, 1,
                                      0x80000000])}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x80000000, 1, 0, 0]))
            with self.subTest(mod=mod.__name__, op="vpaddq-extremes"):
                m = run(mod, CASES["vpaddq"],
                        {1: OLD,
                         2: pack(64, [0x7FFFFFFFFFFFFFFF,
                                      0xFFFFFFFFFFFFFFFF]),
                         3: pack(64, [1, 2])},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x8000000000000000, 1]))
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xFE, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x30, 0, 0x03, 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xFE, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x30, 0x1C, 0x03, 0x36]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFE, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0x30, 0x21, 0x03, 0x23]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xFE, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [0x30, 0xFFFFFFFB, 0x03, 0x13]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
