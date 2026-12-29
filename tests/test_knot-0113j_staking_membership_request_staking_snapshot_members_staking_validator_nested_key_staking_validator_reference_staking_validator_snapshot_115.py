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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# knotb/knotw k1, k2 (two-byte VEX, W=0)
KB = [0xC5, 0xF9, 0x44, 0xCA]
KW = [0xC5, 0xF8, 0x44, 0xCA]
# knotd/knotq k1, k2 (three-byte VEX, W=1)
KD = [0xC4, 0xE1, 0xF9, 0x44, 0xCA]
KQ = [0xC4, 0xE1, 0xF8, 0x44, 0xCA]
# knotb/knotw three-byte W=0 forms; knotb k7, k6
KB3 = [0xC4, 0xE1, 0x79, 0x44, 0xCA]
KW3 = [0xC4, 0xE1, 0x78, 0x44, 0xCA]
KB_HIGH = [0xC5, 0xF9, 0x44, 0xFE]
# VEX.X=0 / VEX.B=0 knotd (ignored by hardware)
KD_X0 = [0xC4, 0xA1, 0xF9, 0x44, 0xCA]
KD_B0 = [0xC4, 0xC1, 0xF9, 0x44, 0xCA]


def runk(mod, raw, ks, flags=False):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = flags
    machine.sf = machine.of = machine.pf = machine.af = False
    for index, value in ks.items():
        machine.k[index] = value
    machine.step(dec(mod, raw))
    return machine


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, op, size, width in ((KB, "knotb", 4, 1),
                                             (KW, "knotw", 4, 2),
                                             (KD, "knotd", 5, 4),
                                             (KQ, "knotq", 5, 8),
                                             (KB3, "knotb", 5, 1),
                                             (KW3, "knotw", 5, 2),
                                             (KD_X0, "knotd", 5, 4),
                                             (KD_B0, "knotd", 5, 4)):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                     (op, ("k", 1), ("k", 2), size, width))
                row = dec(mod, KB_HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("knotb", ("k", 7), ("k", 6)))
                # pp=10/11, VEX.L=1, VEX.vvvv != 1111,
                # m-mmmm 00/0F38/0F3A, VEX.R=0, memory
                # source, another opcode, legacy prefix
                # or REX before VEX, EVEX form
                for raw in ([0xC5, 0xFA, 0x44, 0xCA],
                            [0xC5, 0xFB, 0x44, 0xCA],
                            [0xC5, 0xFD, 0x44, 0xCA],
                            [0xC5, 0xF1, 0x44, 0xCA],
                            [0xC4, 0xE0, 0xF9, 0x44, 0xCA],
                            [0xC4, 0xE2, 0xF9, 0x44, 0xCA],
                            [0xC4, 0xE3, 0xF9, 0x44, 0xCA],
                            [0xC5, 0x79, 0x44, 0xCA],
                            [0xC5, 0xF9, 0x44, 0x0A],
                            [0xC5, 0xF9, 0x45, 0xCA],
                            [0x66, 0xC5, 0xF9, 0x44, 0xCA],
                            [0x48, 0xC5, 0xF9, 0x44, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x44, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors; dest preset all-ones so
        # upper-bit zeroing is checked too
        cases = [(KB, 0x0F0F0F0F0F0F0F0F, 0xF0),
                 (KW, 0x0F0F0F0F0F0F0F0F, 0xF0F0),
                 (KD, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0),
                 (KQ, 0x0F0F0F0F0F0F0F0F, 0xF0F0F0F0F0F0F0F0),
                 (KB, 0, 0xFF), (KW, 0, 0xFFFF),
                 (KD, 0, 0xFFFFFFFF), (KQ, 0, (1 << 64) - 1),
                 (KB, (1 << 64) - 1, 0), (KQ, (1 << 64) - 1, 0),
                 (KB, 0x8000000000000001, 0xFE),
                 (KW, 0x8000000000000001, 0xFFFE),
                 (KD, 0x8000000000000001, 0xFFFFFFFE),
                 (KQ, 0x8000000000000001, 0x7FFFFFFFFFFFFFFE)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, src, want in cases:
                    m = runk(mod, raw, {1: (1 << 64) - 1, 2: src})
                    self.assertEqual(m.k[1], want, (raw, src))
                # dest aliases source; flags untouched
                m = runk(mod, KW, {1: 0x0F0F}, flags=True)
                self.assertEqual(m.k[2], 0)
                m = runk(mod, [0xC5, 0xF8, 0x44, 0xC9],
                         {1: 0x0F0F}, flags=True)
                self.assertEqual(m.k[1], 0xF0F0)
                self.assertTrue(m.cf and m.zf)


if __name__ == "__main__":
    unittest.main()
