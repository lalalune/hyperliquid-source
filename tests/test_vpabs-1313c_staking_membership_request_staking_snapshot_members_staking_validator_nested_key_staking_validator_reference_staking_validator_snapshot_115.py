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


# vpabsd/vpabsq xmm1{k3}, xmm3 and {z} forms
CASES = {"vpabsd": [0x62, 0xF2, 0x7D, 0x0B, 0x1E, 0xCB],
         "vpabsq": [0x62, 0xF2, 0xFD, 0x0B, 0x1F, 0xCB],
         "vpabsdz": [0x62, 0xF2, 0x7D, 0x8B, 0x1E, 0xCB],
         "vpabsqz": [0x62, 0xF2, 0xFD, 0x8B, 0x1F, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
# dwords low to high: -1, INT32_MIN, -3, 5
SRC = pack(32, [0xFFFFFFFF, 0x80000000, 0xFFFFFFFD, 5])
# qwords low to high: INT64_MIN, -5
SRCQ = pack(64, [0x8000000000000000, 0xFFFFFFFFFFFFFFFB])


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
                                      (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x8F, 0x1E, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpabsd", "m", 16,
                                  (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0xFD, 0x09, 0x1F, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpabsq", "m", -16, 1 << 8))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, EVEX.vvvv not 1111 (reserved
                # for unary), wrong mm (0F3A, 0F,
                # none), wrong opcode, opcode/W
                # mismatch both ways, dest above
                # xmm15 (R' cleared), source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x2B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x4B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x03, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x79, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x75, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x05, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x1D, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x1F, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0B, 0x1E, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0B, 0x1E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/F/DQ/VL vectors:
            # source dwords -1, INT32_MIN, -3, 5,
            # old dest a0..a3.
            with self.subTest(mod=mod.__name__, op="vpabsd"):
                m = run(mod, CASES["vpabsd"], {1: OLD, 3: SRC},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [1, 0xA1, 3, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpabsdz"):
                m = run(mod, CASES["vpabsdz"], {1: OLD, 3: SRC},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [1, 0, 3, 0]))
            with self.subTest(mod=mod.__name__, op="vpabsd-full"):
                # INT32_MIN absolute value wraps
                # to itself.
                m = run(mod, CASES["vpabsd"], {1: OLD, 3: SRC},
                        k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [1, 0x80000000, 3, 5]))
            with self.subTest(mod=mod.__name__, op="vpabsq"):
                m = run(mod, CASES["vpabsq"], {1: OLD, 3: SRCQ},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0, 0x80000000, 0xA2, 0xA3]))
            with self.subTest(mod=mod.__name__, op="vpabsqz"):
                m = run(mod, CASES["vpabsqz"], {1: OLD, 3: SRCQ},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x8000000000000000, 0]))
            with self.subTest(mod=mod.__name__, op="vpabsq-full"):
                # INT64_MIN wraps to itself, -5
                # becomes 5.
                m = run(mod, CASES["vpabsq"], {1: OLD, 3: SRCQ},
                        k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x8000000000000000, 5]))
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8F, 0x1E, 0x48, 0x01],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [1, 0, 3, 0]))
            with self.subTest(mod=mod.__name__, op="mem-q-negdisp"):
                m = run(mod, [0x62, 0xF2, 0xFD, 0x09, 0x1F, 0x48, 0xFF],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRCQ},
                        k={1: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(64, [0x8000000000000000, 5]))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x0B, 0x1E, 0xDB],
                        {3: SRC}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [1, 0x80000000, 3, 5]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpabsd"], {1: OLD, 3: SRC},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpabsdz"], {1: OLD, 3: SRC},
                        k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
