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


# vpermilps xmm3, xmm1, 0x1b
CASE = [0xC4, 0xE3, 0x79, 0x04, 0xD9, 0x1B]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(values))


# Native vectors: source dwords with sign bits and
# distinct payloads; imm8 0x1b reverses the lanes,
# 0x00 broadcasts lane 0, 0xff broadcasts lane 3 and
# 0xe4 is the identity.  Lanes are copied bit-exact.
SRC = pack32([0x80000000, 0x81111111, 0x82222222, 0x83333333])
EXPECT_REV = pack32([0x83333333, 0x82222222, 0x81111111, 0x80000000])
MEMSRC = pack32([0x11111111, 0x22222222, 0x33333333, 0x44444444])
EXPECT_MEM = pack32([0x44444444, 0x33333333, 0x22222222, 0x11111111])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpermilps", ("x", 3), ("x", 1), 0x1B, 6))
                # vpermilps xmm11, xmm9, 0xe4
                row = dec(mod, [0xC4, 0x43, 0x79, 0x04, 0xD9, 0xE4])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 0xE4))
                # Memory source, disp8 unscaled
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x04, 0x58, 0x10, 0x1B])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpermilps", ("x", 3), "m", 16, 0x1B, 7))
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x04, 0x58, 0xF0, 0x1B])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # W=1, L=1, pp none/F3/F2, m-mmmm 0F38 vpshufb/
                # 0F/none, opcode 05 vpermilpd/other opcode,
                # VEX.vvvv != 1111, 2-byte VEX, legacy form,
                # legacy prefix or REX before VEX, EVEX
                for raw in ([0xC4, 0xE3, 0xF9, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x7D, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x78, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x7A, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x7B, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE2, 0x79, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE1, 0x79, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE0, 0x79, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x79, 0x05, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x79, 0x0C, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x71, 0x04, 0xD9, 0x1B],
                            [0xC4, 0xE3, 0x01, 0x04, 0xD9, 0x1B],
                            [0xC5, 0x79, 0x04, 0xD9, 0x1B],
                            [0x66, 0x0F, 0x3A, 0x04, 0xD9, 0x1B],
                            [0x66, 0xC4, 0xE3, 0x79, 0x04, 0xD9, 0x1B],
                            [0x48, 0xC4, 0xE3, 0x79, 0x04, 0xD9, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x08, 0x04, 0xD9, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reverse"):
                m = run(mod, CASE, {1: SRC, 3: (1 << 128) - 1})
                self.assertEqual(m.xmm[3], EXPECT_REV)
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="identity"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x04, 0xD9, 0xE4],
                        {1: SRC})
                self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__, op="broadcast0"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x04, 0xD9, 0x00],
                        {1: SRC})
                self.assertEqual(m.xmm[3],
                                 pack32([0x80000000] * 4))
            with self.subTest(mod=mod.__name__, op="broadcast3"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x04, 0xD9, 0xFF],
                        {1: SRC})
                self.assertEqual(m.xmm[3],
                                 pack32([0x83333333] * 4))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x04, 0x58, 0x10, 0x1B],
                        {}, {0: 0x1000}, {0x1010: MEMSRC})
                self.assertEqual(m.xmm[3], EXPECT_MEM)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x79, 0x04, 0xD9, 0xE4],
                        {9: SRC})
                self.assertEqual(m.xmm[11], SRC)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermilps xmm1, xmm1, 0x1b
                m = run(mod, [0xC4, 0xE3, 0x79, 0x04, 0xC9, 0x1B],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT_REV)


if __name__ == "__main__":
    unittest.main()
