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


# valignd/q xmm1{k3}, xmm2, xmm3, imm8 and {z} forms
CASES = {"valignd": [0x62, 0xF3, 0x6D, 0x0B, 0x03, 0xCB, 1],
         "valignq": [0x62, 0xF3, 0xED, 0x0B, 0x03, 0xCB, 1],
         "valigndz": [0x62, 0xF3, 0x6D, 0x8B, 0x03, 0xCB, 1],
         "valignqz": [0x62, 0xF3, 0xED, 0x8B, 0x03, 0xCB, 1]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(32, [0xA0, 0xA1, 0xA2, 0xA3])
SRC1 = pack(32, [0x10, 0x11, 0x12, 0x13])
SRC2 = pack(32, [0x20, 0x21, 0x22, 0x23])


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
                                      2 | (3 << 8) | z | (1 << 20)))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x8F, 0x03, 0x48, 0x01, 2])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("valignd", "m", 16,
                                  2 | (7 << 8) | (1 << 16) | (2 << 20)))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x09, 0x03, 0x48, 0xFF, 1])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("valignd", "m", -16,
                                  2 | (1 << 8) | (1 << 20)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm, wrong opcode, dest
                # above xmm15 (R' cleared), second
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x2B, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x4B, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x1B, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x03, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6E, 0x0B, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x69, 0x0B, 0x03, 0xCB, 1],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x03, 0xCB, 1],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xFF, 0xCB, 1],
                            [0x62, 0xE3, 0x6D, 0x0B, 0x03, 0xCB, 1],
                            [0x62, 0xB3, 0x6D, 0x0B, 0x03, 0xCB, 1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512F/VL vectors: first
            # source 10..13 over second 20..23,
            # old dest a0..a3.
            with self.subTest(mod=mod.__name__, op="valignd-imm0"):
                raw = CASES["valignd"][:-1] + [0]
                m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1], SRC2)
            with self.subTest(mod=mod.__name__, op="valignd"):
                m = run(mod, CASES["valignd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x21, 0xA1, 0x23, 0xA3]))
            with self.subTest(mod=mod.__name__, op="valigndz"):
                m = run(mod, CASES["valigndz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x21, 0, 0x23, 0]))
            with self.subTest(mod=mod.__name__, op="valignd-imm5"):
                raw = CASES["valignd"][:-1] + [5]
                m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x21, 0x22, 0x23, 0x10]))
            with self.subTest(mod=mod.__name__, op="valignd-imm255"):
                raw = CASES["valignd"][:-1] + [255]
                m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x23, 0x10, 0x11, 0x12]))
            with self.subTest(mod=mod.__name__, op="valignq"):
                m = run(mod, CASES["valignq"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x22, 0x23, 0xA2, 0xA3]))
            with self.subTest(mod=mod.__name__, op="valignqz"):
                m = run(mod, CASES["valignqz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x1})
                self.assertEqual(m.xmm[1], pack(32, [0x22, 0x23, 0, 0]))
            with self.subTest(mod=mod.__name__, op="valignq-imm3"):
                raw = CASES["valignq"][:-1] + [3]
                m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x22, 0x23, 0x10, 0x11]))
            with self.subTest(mod=mod.__name__, op="valignq-imm2"):
                raw = CASES["valignq"][:-1] + [2]
                m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0x3})
                self.assertEqual(m.xmm[1], SRC2)
            with self.subTest(mod=mod.__name__, op="mem-d-z-k7"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x8F, 0x03, 0x48, 0x01, 2],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5})
                self.assertEqual(m.xmm[1], pack(32, [0x22, 0, 0x10, 0]))
            with self.subTest(mod=mod.__name__, op="mem-d-negdisp"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x09, 0x03, 0x48, 0xFF, 1],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xF})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0x21, 0x22, 0x23, 0x10]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x03, 0xDB, 1],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[3],
                                 pack(32, [0x21, 0x21, 0x23, 0x23]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x0B, 0x03, 0xD3, 1],
                        {2: SRC1, 3: SRC2}, k={3: 0x5})
                self.assertEqual(m.xmm[2],
                                 pack(32, [0x21, 0x11, 0x23, 0x13]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["valignd"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
