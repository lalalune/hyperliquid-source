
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


# vpsravd/vpsravq xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpsravd": [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xCB],
         "vpsravdz": [0x62, 0xF2, 0x6D, 0x8B, 0x46, 0xCB],
         "vpsravq": [0x62, 0xF2, 0xED, 0x0B, 0x46, 0xCB],
         "vpsravqz": [0x62, 0xF2, 0xED, 0x8B, 0x46, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
SRCD = pack(32, [0xFFFFFFF0, 0x80000000, 0x7FFFFFFF, 0xFFFFFFFF])
CNTD = pack(32, [2, 31, 32, 33])
FULLD = pack(32, [0xFFFFFFFC, 0xFFFFFFFF, 0, 0xFFFFFFFF])
OLDQ = pack(64, [0xA0, 0xA1])
SRCQ = pack(64, [0xFFFFFFFFFFFFFFC0, 0x8000000000000000])
CNTQ = pack(64, [3, 63])
FULLQ = pack(64, [0xFFFFFFFFFFFFFFF8, 0xFFFFFFFFFFFFFFFF])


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
                row = dec(mod, [0x62, 0xF2, 0xED, 0x8F, 0x46, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravq", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x46, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsravd", "m", -16, 2 | (1 << 8)))
                row = dec(mod, [0x62, 0x52, 0x2D, 0x09, 0x46, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsravd", ("x", 9), ("x", 11),
                                  10 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F and 0F3A),
                # wrong opcode, dest above xmm15
                # (R' cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x47, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x46, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x46, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors: dword
            # src fffffff0,80000000,7fffffff,
            # ffffffff with counts 2,31,32,33
            # gives fffffffc,ffffffff,0,ffffffff
            # (count >= 32 saturates to sign
            # fill, not masked); old a0..a3.
            with self.subTest(mod=mod.__name__, op="d-full"):
                m = run(mod, CASES["vpsravd"], {1: OLD, 2: SRCD, 3: CNTD},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], FULLD)
            with self.subTest(mod=mod.__name__, op="d-mask5-merge"):
                m = run(mod, CASES["vpsravd"], {1: OLD, 2: SRCD, 3: CNTD},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xFFFFFFFC, 0xA1, 0, 0xA3]))
            with self.subTest(mod=mod.__name__, op="d-mask5-zero"):
                m = run(mod, CASES["vpsravdz"], {1: OLD, 2: SRCD, 3: CNTD},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xFFFFFFFC, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="d-mask0-merge"):
                m = run(mod, CASES["vpsravd"], {1: OLD, 2: SRCD, 3: CNTD},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="d-bigcounts"):
                cnt = pack(32, [0xFFFFFFFF, 0x20, 0x80000000, 0])
                m = run(mod, CASES["vpsravd"], {1: OLD, 2: SRCD, 3: cnt},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xFFFFFFFF, 0xFFFFFFFF, 0, 0xFFFFFFFF]))
            # Qword src ffffffffffffffc0,
            # 8000000000000000 with counts 3,63
            # gives fffffffffffffff8,
            # ffffffffffffffff; old a0,a1.
            with self.subTest(mod=mod.__name__, op="q-full"):
                m = run(mod, CASES["vpsravq"], {1: OLDQ, 2: SRCQ, 3: CNTQ},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1], FULLQ)
            with self.subTest(mod=mod.__name__, op="q-mask1-merge"):
                m = run(mod, CASES["vpsravq"], {1: OLDQ, 2: SRCQ, 3: CNTQ},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    64, [0xFFFFFFFFFFFFFFF8, 0xA1]))
            with self.subTest(mod=mod.__name__, op="q-mask2-zero"):
                m = run(mod, CASES["vpsravqz"], {1: OLDQ, 2: SRCQ, 3: CNTQ},
                        k={3: 0x2})
                self.assertEqual(m.xmm[1], pack(
                    64, [0, 0xFFFFFFFFFFFFFFFF]))
            with self.subTest(mod=mod.__name__, op="q-bigcounts"):
                for cnt in (pack(64, [64, 65]),
                            pack(64, [0x100000000, 0xFFFFFFFF])):
                    m = run(mod, CASES["vpsravq"],
                            {1: OLDQ, 2: SRCQ, 3: cnt}, k={3: 0x3})
                    self.assertEqual(m.xmm[1], pack(
                        64, [0xFFFFFFFFFFFFFFFF] * 2))
            with self.subTest(mod=mod.__name__, op="q-mem-k7z"):
                m = run(mod, [0x62, 0xF2, 0xED, 0x8F, 0x46, 0x48, 0x01],
                        {1: OLDQ, 2: SRCQ}, {0: 0x1000}, {0x1010: CNTQ},
                        k={7: 0x1})
                self.assertEqual(m.xmm[1], pack(
                    64, [0xFFFFFFFFFFFFFFF8, 0]))
            with self.subTest(mod=mod.__name__, op="d-mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x46, 0x48, 0xFF],
                        {1: OLD, 2: SRCD}, {0: 0x1000}, {0x0FF0: CNTD},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1], FULLD)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xDB],
                        {2: SRCD, 3: CNTD}, k={3: 0x5})
                self.assertEqual(m.xmm[3], pack(
                    32, [0xFFFFFFFC, 31, 0, 33]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x46, 0xD3],
                        {2: SRCD, 3: CNTD}, k={3: 0xA})
                self.assertEqual(m.xmm[2], pack(
                    32, [0xFFFFFFF0, 0xFFFFFFFF,
                         0x7FFFFFFF, 0xFFFFFFFF]))


if __name__ == "__main__":
    unittest.main()
