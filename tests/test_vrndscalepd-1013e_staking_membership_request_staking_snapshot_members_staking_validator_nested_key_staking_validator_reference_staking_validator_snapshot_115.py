import pathlib
import struct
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


# vrndscalepd xmm1, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0xFD, 0x08, 0x09, 0xCB, imm]


HIGH = [0x62, 0x53, 0xFD, 0x08, 0x09, 0xCB, 9]  # xmm9, xmm11, 9
MEM = [0x62, 0xF3, 0xFD, 0x08, 0x09, 0x08, 1]  # xmm1, [rax], 1
MEM16 = [0x62, 0xF3, 0xFD, 0x08, 0x09, 0x48, 0x01, 2]  # [rax+16], 2
SIB = [0x62, 0xB3, 0xFD, 0x08, 0x09, 0x0C, 0x01, 4]  # [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0xFD, 0x08, 0x09, 0xC9, 0]  # xmm1, xmm1, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrndscalepd", ("x", 1), ("x", 3), 0, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 1))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # pp none/F3/F2, W=0, EVEX.vvvv != 1111,
                # m-mmmm 00/0F/0F38, opcode 08, dest/src
                # xmm17, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xFD, 0x09, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x88, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x18, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x28, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x48, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x68, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x00, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFC, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFE, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFF, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xF5, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF0, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF1, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF2, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x08, 0x08, 0xCB, 0],
                            [0x62, 0xE3, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x62, 0xB3, 0xFD, 0x08, 0x09, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0xFD, 0x08, 0x09, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xFD, 0x08, 0x09, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors for [1.5, -0.4]
        source = pack([1.5, -0.4])
        cases = [(0, [2.0, -0.0]),
                 (1, [1.0, -1.0]),
                 (2, [2.0, -0.0]),
                 (3, [1.0, -0.0]),
                 (4, [2.0, -0.0]),
                 (9, [1.0, -1.0]),
                 (0x10, [1.5, -0.5]),
                 (0x11, [1.5, -0.5]),
                 (0x12, [1.5, -0.0]),
                 (0x13, [1.5, -0.0]),
                 (0x80, [1.5, -102 / 256]),
                 (0x81, [1.5, -103 / 256]),
                 (0xFF, [1.5, -13107 / 32768])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {3: source, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                m = run(mod, base(0), {3: pack([2.5, -1.5])})
                self.assertEqual(m.xmm[1], pack([2.0, -2.0]))
                m = run(mod, base(2), {3: pack([2.5, -1.5])})
                self.assertEqual(m.xmm[1], pack([3.0, -1.0]))
                # SNaN quieted, QNaN/inf/-0 preserved
                m = run(mod, base(0),
                        {3: pack_bits([0x7FF0000000000001,
                                       0xFFF8000000000000])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0xFFF8000000000000]))
                m = run(mod, base(0),
                        {3: pack_bits([0x7FF0000000000000,
                                       0x8000000000000000])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000000, 0x8000000000000000]))
                big = pack([4503599627370496.0, 1e300])
                m = run(mod, base(1), {3: big})
                self.assertEqual(m.xmm[1], big)
                frac = pack([0.49999999999999994, -2.5])
                m = run(mod, base(1), {3: frac})
                self.assertEqual(m.xmm[1], pack([0.0, -3.0]))
                m = run(mod, base(2), {3: frac})
                self.assertEqual(m.xmm[1], pack([1.0, -2.0]))
                m = run(mod, HIGH, {11: source})
                self.assertEqual(m.xmm[9], pack([1.0, -1.0]))
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: source})
                self.assertEqual(m.xmm[1], pack([1.0, -1.0]))
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]),
                         0x1010: source})
                self.assertEqual(m.xmm[1], pack([2.0, -0.0]))
                m = run(mod, ALIAS, {1: source})
                self.assertEqual(m.xmm[1], pack([2.0, -0.0]))


if __name__ == "__main__":
    unittest.main()
