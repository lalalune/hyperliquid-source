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


# vpshufd xmm1{k3}, xmm2, 0x1b and {z} form
CASES = {"vpshufd": [0x62, 0xF1, 0x7D, 0x0B, 0x70, 0xCA, 0x1B],
         "vpshufdz": [0x62, 0xF1, 0x7D, 0x8B, 0x70, 0xCA, 0x1B]}


def pack(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = pack([0xA0, 0xA1, 0xA2, 0xA3])
SRC = pack([10, 20, 30, 40])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpshufd")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2),
                                      0x1B | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x7D, 0x8F, 0x70, 0x48, 0x01, 0x1B])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpshufd", "m", 16,
                                  0x1B | (7 << 8) | (1 << 16), 8))
                row = dec(mod, [0x62, 0xF1, 0x7D, 0x09, 0x70, 0x48, 0xFF, 0x1B])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpshufd", "m", -16, 0x1B | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, vvvv not
                # reserved 1111, wrong pp (F3, F2,
                # none), U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode, W=1,
                # dest above xmm15 (R' cleared),
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x7D, 0x08, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x2B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x4B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x1B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x03, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x75, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x05, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7E, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7C, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x79, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF0, 0x7D, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x0B, 0xFF, 0xCA, 0x1B],
                            [0x62, 0xF1, 0xFD, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xE1, 0x7D, 0x0B, 0x70, 0xCA, 0x1B],
                            [0x62, 0xB1, 0x7D, 0x0B, 0x70, 0xCA, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors: source
            # dwords 10,20,30,40, old a0..a3,
            # imm8 0x1b selects 3,2,1,0.
            with self.subTest(mod=mod.__name__, op="merge-mask5"):
                m = run(mod, CASES["vpshufd"], {1: OLD, 2: SRC}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([40, 0xA1, 20, 0xA3]))
            with self.subTest(mod=mod.__name__, op="zero-mask5"):
                m = run(mod, CASES["vpshufdz"], {1: OLD, 2: SRC}, k={3: 0x5})
                self.assertEqual(m.xmm[1], pack([40, 0, 20, 0]))
            with self.subTest(mod=mod.__name__, op="full-1b"):
                m = run(mod, CASES["vpshufd"], {1: OLD, 2: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([40, 30, 20, 10]))
            with self.subTest(mod=mod.__name__, op="full-imm00"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x0B, 0x70, 0xCA, 0x00],
                        {1: OLD, 2: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([10, 10, 10, 10]))
            with self.subTest(mod=mod.__name__, op="full-immff"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x0B, 0x70, 0xCA, 0xFF],
                        {1: OLD, 2: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack([40, 40, 40, 40]))
            with self.subTest(mod=mod.__name__, op="full-imme4"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x0B, 0x70, 0xCA, 0xE4],
                        {1: OLD, 2: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x8F, 0x70, 0x48, 0x01, 0x1B],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC}, k={7: 0x5})
                self.assertEqual(m.xmm[1], pack([40, 0, 20, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x09, 0x70, 0x48, 0xFF, 0x1B],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRC}, k={1: 0xF})
                self.assertEqual(m.xmm[1], pack([40, 30, 20, 10]))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x0B, 0x70, 0xD2, 0x1B],
                        {2: SRC}, k={3: 0x5})
                self.assertEqual(m.xmm[2], pack([40, 20, 20, 40]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpshufd"], {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpshufdz"], {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
