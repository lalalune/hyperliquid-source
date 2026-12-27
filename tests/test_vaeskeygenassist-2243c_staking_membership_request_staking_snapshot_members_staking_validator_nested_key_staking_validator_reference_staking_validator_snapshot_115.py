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


# vaeskeygenassist xmm3, xmm2, 0x01
CASE = [0xC4, 0xE3, 0x79, 0xDF, 0xDA, 0x01]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Native vectors: source dwords low to high
# 01020304 11121314 21222324 31323334; dest is
# SubWord(x1), SubWord(RotWord(x1))^RCON,
# SubWord(x3), SubWord(RotWord(x3))^RCON.
SRC = pack32([0x01020304, 0x11121314, 0x21222324, 0x31323334])
EXPECT01 = pack32([0x82C97DFA, 0xFA82C97C, 0xC723C318, 0x18C723C2])
EXPECT80 = pack32([0x82C97DFA, 0xFA82C9FD, 0xC723C318, 0x18C72343])
EXPECT1B = pack32([0x82C97DFA, 0xFA82C966, 0xC723C318, 0x18C723D8])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vaeskeygenassist", ("x", 3), ("x", 2), 1, 6))
                # W=1 accepted (ignored by CPU, native)
                row = dec(mod, [0xC4, 0xE3, 0xF9, 0xDF, 0xDA, 0x01])
                self.assertEqual((row.op, row.cc), ("vaeskeygenassist", 1))
                # vaeskeygenassist xmm11, xmm9, 0x01
                row = dec(mod, [0xC4, 0x43, 0x79, 0xDF, 0xD9, 0x01])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 1))
                # Memory source, disp8 unscaled
                row = dec(mod, [0xC4, 0xE3, 0x79, 0xDF, 0x58, 0x10, 0x1B])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vaeskeygenassist", ("x", 3), "m", 16,
                                  0x1B, 7))
                row = dec(mod, [0xC4, 0xE3, 0x79, 0xDF, 0x58, 0xF0, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none/F3/F2, VEX.vvvv != 1111,
                # m-mmmm 0F38 (vaesdec) / 0F / none,
                # opcode DE / other opcode, 2-byte VEX,
                # legacy prefix or REX before VEX, EVEX
                for raw in ([0xC4, 0xE3, 0x7D, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x78, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x7A, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x7B, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x01, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE2, 0x79, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE1, 0x79, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE0, 0x79, 0xDF, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x79, 0xDE, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x79, 0x0C, 0xDA, 0x01],
                            [0xC5, 0x79, 0xDF, 0xDA, 0x01],
                            [0x66, 0xC4, 0xE3, 0x79, 0xDF, 0xDA, 0x01],
                            [0x48, 0xC4, 0xE3, 0x79, 0xDF, 0xDA, 0x01],
                            [0x62, 0xF3, 0x7D, 0x08, 0xDF, 0xDA, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg-imm01"):
                m = run(mod, CASE, {2: SRC, 3: 0})
                self.assertEqual(m.xmm[3], EXPECT01)
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="imm80"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0xDF, 0xDA, 0x80],
                        {2: SRC})
                self.assertEqual(m.xmm[3], EXPECT80)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE3, 0xF9, 0xDF, 0xDA, 0x01],
                        {2: SRC})
                self.assertEqual(m.xmm[3], EXPECT01)
            with self.subTest(mod=mod.__name__, op="mem-imm1b"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0xDF, 0x58, 0x10, 0x1B],
                        {}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[3], EXPECT1B)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x79, 0xDF, 0xD9, 0x01],
                        {9: SRC})
                self.assertEqual(m.xmm[11], EXPECT01)
            with self.subTest(mod=mod.__name__, op="alias-src"):
                # vaeskeygenassist xmm2, xmm2, 0x01
                m = run(mod, [0xC4, 0xE3, 0x79, 0xDF, 0xD2, 0x01],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT01)


if __name__ == "__main__":
    unittest.main()
