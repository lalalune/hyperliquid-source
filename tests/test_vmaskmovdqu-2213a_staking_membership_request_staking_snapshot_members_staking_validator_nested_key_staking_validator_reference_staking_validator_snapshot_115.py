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


# vmaskmovdqu xmm1, xmm2 (2-byte VEX)
CASE = [0xC5, 0xF9, 0xF7, 0xCA]
# vmaskmovdqu xmm11, xmm9 (3-byte VEX, high regs)
HIGH = [0xC4, 0x41, 0x79, 0xF7, 0xD9]

SRC = int.from_bytes(bytes(0xA0 + i for i in range(16)), "little")
# Native vector: mask sign bit set on bytes 0,3,6,9,12,15
MASK = int.from_bytes(bytes(0xFF if i % 3 == 0 else 0x7F
                            for i in range(16)), "little")
PRESET = int.from_bytes(bytes([0xEE] * 16), "little")
EXPECT = bytes(0xA0 + i if i % 3 == 0 else 0xEE for i in range(16))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmaskmovdqu", ("x", 1), ("x", 2), 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmaskmovdqu", ("x", 11), ("x", 9), 5))
                # 3-byte form, W=0 and W=1 (W ignored, native),
                # and VEX.B extending the mask to xmm10
                for raw, b in (([0xC4, 0xE1, 0x79, 0xF7, 0xCA], ("x", 2)),
                               ([0xC4, 0xE1, 0xF9, 0xF7, 0xCA], ("x", 2)),
                               ([0xC4, 0xC1, 0x79, 0xF7, 0xCA], ("x", 10))):
                    row = dec(mod, raw)
                    self.assertEqual((row.a, row.b), (("x", 1), b))
                # L=1, pp none/F2/F3, VEX.vvvv != 1111 (2- and
                # 3-byte), ModRM memory operand (mod 0/1),
                # m-mmmm 0F38/0F3A, other opcode, legacy
                # prefix or REX before VEX, EVEX, and the
                # legacy SSE2 maskmovdqu form
                for raw in ([0xC5, 0xFD, 0xF7, 0xCA],
                            [0xC5, 0xF8, 0xF7, 0xCA],
                            [0xC5, 0xFA, 0xF7, 0xCA],
                            [0xC5, 0xFB, 0xF7, 0xCA],
                            [0xC5, 0xF1, 0xF7, 0xCA],
                            [0xC5, 0x81, 0xF7, 0xCA],
                            [0xC4, 0xE1, 0x71, 0xF7, 0xCA],
                            [0xC4, 0xE1, 0x7D, 0xF7, 0xCA],
                            [0xC5, 0xF9, 0xF7, 0x0A],
                            [0xC5, 0xF9, 0xF7, 0x4A, 0x10],
                            [0xC4, 0xE2, 0x79, 0xF7, 0xCA],
                            [0xC4, 0xE3, 0x79, 0xF7, 0xCA],
                            [0xC5, 0xF9, 0xF6, 0xCA],
                            [0x66, 0xC5, 0xF9, 0xF7, 0xCA],
                            [0x48, 0xC5, 0xF9, 0xF7, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0xF7, 0xCA],
                            [0x66, 0x0F, 0xF7, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="partial"):
                m = run(mod, CASE, {1: SRC, 2: MASK}, {7: 0x1000},
                        {0x1000: PRESET})
                self.assertEqual(m.memory.bytes_at(0x1000, 16), EXPECT)
                self.assertEqual((m.xmm[1], m.xmm[2]), (SRC, MASK))
            with self.subTest(mod=mod.__name__, op="all-and-none"):
                m = run(mod, CASE, {1: SRC, 2: (1 << 128) - 1},
                        {7: 0x1000}, {0x1000: PRESET})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 SRC.to_bytes(16, "little"))
                m = run(mod, CASE, {1: SRC, 2: 0}, {7: 0x1000},
                        {0x1000: PRESET})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 bytes([0xEE] * 16))
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, HIGH, {11: SRC, 9: MASK}, {7: 0x2000},
                        {0x2000: PRESET})
                self.assertEqual(m.memory.bytes_at(0x2000, 16), EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src-mask"):
                # vmaskmovdqu xmm1, xmm1: mask is the source
                # itself, sign bit set on even bytes only
                both = int.from_bytes(
                    bytes(0x80 + i if i % 2 == 0 else i
                          for i in range(16)), "little")
                m = run(mod, [0xC5, 0xF9, 0xF7, 0xC9], {1: both},
                        {7: 0x1000}, {0x1000: PRESET})
                self.assertEqual(
                    m.memory.bytes_at(0x1000, 16),
                    bytes(0x80 + i if i % 2 == 0 else 0xEE
                          for i in range(16)))


if __name__ == "__main__":
    unittest.main()
