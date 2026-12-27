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


# vpmovusqb xmm1, xmm2 / vpmovsqb xmm1, xmm2 (EVEX.128, dest is r/m)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1]
CASE_S = [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD1]
# vpmovusqb xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x12, 0xD3]
# vpmovusqb word [rcx], xmm2 and vpmovsqb word [rcx+2], xmm10
# (disp8=1 scaled by 2)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x12, 0x11]
MEM2 = [0x62, 0x72, 0x7E, 0x08, 0x22, 0x51, 0x01]
# vpmovusqb word [rcx+rax*2], xmm2 (SIB)
SIB = [0x62, 0xF2, 0x7E, 0x08, 0x12, 0x14, 0x41]
# vpmovusqb word [rip+0x100], xmm2
RIP = [0x62, 0xF2, 0x7E, 0x08, 0x12, 0x15, 0x00, 0x01, 0x00, 0x00]

MASK64 = (1 << 64) - 1


def lanes(lo, hi):
    return (lo & MASK64) | ((hi & MASK64) << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusqb", ("x", 1), ("x", 2), 6, 2))
                row = dec(mod, CASE_S)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsqb", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 2)))
                row = dec(mod, MEM2)
                self.assertEqual((row.a, row.b, row.size),
                                 (("m", 1, None, 1, 2, False), ("x", 10), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.a, ("m", 1, 0, 2, 0, False))
                row = dec(mod, RIP)
                self.assertEqual(row.a, ("m", None, None, 1, 0x10A, False))
                # L'L=01/10/11, writemask aaa=1 (unsupported),
                # z with aaa=0, EVEX.b, EVEX.V'=0, pp none/66/F2,
                # EVEX.W=1, m-mmmm 0F/0F3A, EVEX.vvvv != 1111,
                # EVEX.R'=0 (source xmm20), EVEX.X=0 with a
                # register dest (dest xmm20), other opcode,
                # legacy prefix or REX before EVEX, VEX form
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x68, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x12, 0x11],
                            [0x62, 0xF2, 0x7E, 0x00, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x12, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x12, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x12, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x12, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x12, 0xE1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x12, 0xD4],
                            [0x62, 0xF2, 0x7E, 0x08, 0x13, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD1],
                            [0xC4, 0xE2, 0x7E, 0x12, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="unsigned"):
                # Native: unsigned qword lanes clamp to 255;
                # a lane of all ones is huge, not negative.
                for lo, hi, expect in ((0, 1, 0x0100),
                                       (127, 128, 0x807F),
                                       (255, 256, 0xFFFF),
                                       (254, -1, 0xFE | 0xFF << 8),
                                       (-1, 0, 0x00FF)):
                    m = run(mod, CASE_US,
                            {1: (1 << 128) - 1, 2: lanes(lo, hi)})
                    self.assertEqual(m.xmm[1], expect)
                    self.assertEqual(m.xmm[2], lanes(lo, hi))
            with self.subTest(mod=mod.__name__, op="signed"):
                for lo, hi, expect in ((0, 1, 0x0100),
                                       (127, 128, 0x7F7F),
                                       (-128, -129, 0x8080),
                                       (-1, 0, 0x00FF),
                                       (1000000, -1000000, 0x807F)):
                    m = run(mod, CASE_S,
                            {1: (1 << 128) - 1, 2: lanes(lo, hi)})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="mem"):
                preset = int.from_bytes(b"\xaa" * 16, "little")
                m = run(mod, MEM, {2: lanes(300, 7)}, {1: 0x1000},
                        {0x1000: preset})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 bytes([255, 7]) + b"\xaa" * 14)
                m = run(mod, MEM2, {10: lanes(300, -5)}, {1: 0x1000},
                        {0x1000: preset})
                self.assertEqual(m.memory.bytes_at(0x1000, 16),
                                 b"\xaa\xaa" + bytes([127, 0xFB])
                                 + b"\xaa" * 12)
                m = run(mod, SIB, {2: lanes(9, 10)},
                        {1: 0x1000, 0: 8}, {0x1010: preset})
                self.assertEqual(m.memory.bytes_at(0x1010, 4),
                                 bytes([9, 10, 0xAA, 0xAA]))
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {10: lanes(-1, 200)})
                self.assertEqual(m.xmm[11], 200 << 8 | 255)
                # vpmovusqb xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xC9],
                        {1: lanes(3, 400)})
                self.assertEqual(m.xmm[1], 255 << 8 | 3)


if __name__ == "__main__":
    unittest.main()
