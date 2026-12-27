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


# vpandd/vpandq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpandd": [0x62, 0xF1, 0x6D, 0x0B, 0xDB, 0xCB],
         "vpandq": [0x62, 0xF1, 0xED, 0x0B, 0xDB, 0xCB],
         "vpanddz": [0x62, 0xF1, 0x6D, 0x8B, 0xDB, 0xCB],
         "vpandqz": [0x62, 0xF1, 0xED, 0x8B, 0xDB, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# Dwords AND: 80000000&7fffffff=0,
# 12345678&ffff0000=12340000,
# 0f0f0f0f&ffffffff=0f0f0f0f,
# ffffffff&0f0f0f0f=0f0f0f0f (native).
SRC1 = pack(32, [0x80000000, 0x12345678, 0x0F0F0F0F, 0xFFFFFFFF])
SRC2 = pack(32, [0x7FFFFFFF, 0xFFFF0000, 0xFFFFFFFF, 0x0F0F0F0F])
QOLD = pack(64, [0xA0, 0xA1])
QSRC1 = pack(64, [0x8000000000000000, 0x0F0F0F0F0F0F0F0F])
QSRC2 = pack(64, [0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDB, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpandd", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDB, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpandd", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F3A, 0F38, none),
                # wrong opcode, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xDB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: dword AND lanes
            # 0,12340000,0f0f0f0f,0f0f0f0f,
            # old dest a0..a3; qword AND lanes
            # 0,0f0f0f0f0f0f0f0f.
            with self.subTest(mod=mod.__name__, op="vpandd"):
                m = run(mod, CASES["vpandd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0, 0xA1, 0x0F0F0F0F, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpanddz"):
                m = run(mod, CASES["vpanddz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0, 0, 0x0F0F0F0F, 0]))
            with self.subTest(mod=mod.__name__, op="vpandq"):
                m = run(mod, CASES["vpandq"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0, 0xA1]))
            with self.subTest(mod=mod.__name__, op="vpandqz"):
                m = run(mod, CASES["vpandqz"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0, 0]))
            with self.subTest(mod=mod.__name__, op="vpandd-fullmask"):
                m = run(mod, CASES["vpandd"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0, 0x12340000,
                                           0x0F0F0F0F, 0x0F0F0F0F]))
            with self.subTest(mod=mod.__name__, op="vpandq-fullmask"):
                m = run(mod, CASES["vpandq"],
                        {1: OLD, 2: QSRC1, 3: QSRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0, 0x0F0F0F0F0F0F0F0F]))
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDB, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0, 0, 0x0F0F0F0F, 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDB, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0, 0x12340000, 0x0F0F0F0F, 0x0F0F0F0F]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDB, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0, 0xFFFF0000, 0x0F0F0F0F, 0x0F0F0F0F]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDB, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [0, 0x12345678, 0x0F0F0F0F, 0xFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpandd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
