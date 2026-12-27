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


# vpord/vporq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpord": [0x62, 0xF1, 0x6D, 0x0B, 0xEB, 0xCB],
         "vporq": [0x62, 0xF1, 0xED, 0x0B, 0xEB, 0xCB],
         "vpordz": [0x62, 0xF1, 0x6D, 0x8B, 0xEB, 0xCB],
         "vporqz": [0x62, 0xF1, 0xED, 0x8B, 0xEB, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# Native vectors: dword OR of SRC1/SRC2 is
# 3f3f3f3f,33333333,80000001,ffffffff;
# qword OR low 333333333f3f3f3f, high
# ffffffff80000001.
SRC1 = pack(32, [0x0F0F0F0F, 0x11111111, 0x80000000, 0])
SRC2 = pack(32, [0x33333333, 0x22222222, 1, 0xFFFFFFFF])
QOLD = pack(64, [0xA0, 0xA1])
QSRC1 = pack(64, [0x111111110F0F0F0F, 0x0000000080000000])
QSRC2 = pack(64, [0x2222222233333333, 0xFFFFFFFF00000001])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xEB, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpord", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEB, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpord", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F3A, 0F, none),
                # wrong opcode, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xEB, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xEB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors (native-verified
            # extremes below): dword OR
            # 3f3f3f3f,33333333,80000001,ffffffff,
            # old dest a0..a3; qword OR low
            # 333333333f3f3f3f.
            with self.subTest(mod=mod.__name__, op="vpord"):
                m = run(mod, CASES["vpord"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x3F3F3F3F, 0xA1, 0x80000001, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpordz"):
                m = run(mod, CASES["vpordz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x3F3F3F3F, 0, 0x80000001, 0]))
            with self.subTest(mod=mod.__name__, op="vporq"):
                m = run(mod, CASES["vporq"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x333333333F3F3F3F, 0xA1]))
            with self.subTest(mod=mod.__name__, op="vporqz"):
                m = run(mod, CASES["vporqz"], {1: QOLD, 2: QSRC1, 3: QSRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x333333333F3F3F3F, 0]))
            with self.subTest(mod=mod.__name__, op="vpord-extremes"):
                m = run(mod, CASES["vpord"],
                        {1: OLD,
                         2: pack(32, [0x80000000, 5, 0x7FFFFFFF,
                                      0xFFFFFFFF]),
                         3: pack(32, [2, 0xFFFFFFFC, 0x80000000,
                                      0])}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x80000002, 0xFFFFFFFD,
                                           0xFFFFFFFF, 0xFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="vporq-extremes"):
                m = run(mod, CASES["vporq"],
                        {1: OLD,
                         2: pack(64, [0x8000000000000000, 5]),
                         3: pack(64, [2,
                                      0xFFFFFFFFFFFFFFFC])},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x8000000000000002,
                                           0xFFFFFFFFFFFFFFFD]))
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xEB, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x3F3F3F3F, 0, 0x80000001, 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEB, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x3F3F3F3F, 0x33333333, 0x80000001, 0xFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEB, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0x3F3F3F3F, 0x22222222, 0x80000001, 0xFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEB, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [0x3F3F3F3F, 0x11111111, 0x80000001, 0]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpord"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
