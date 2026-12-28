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



# vscalefpd xmm1, xmm2, xmm3
BASE = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB]
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x2C, 0xCB]  # xmm9, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x08]  # xmm1, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x2C, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0xED, 0x08, 0x2C, 0x0C, 0x01]  # [rcx+r8]
ALIAS = [0x62, 0xF2, 0xF5, 0x08, 0x2C, 0xCB]  # xmm1, xmm1, xmm3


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
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vscalefpd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2))
                # writemask, z, EVEX.b, L'L != 00, V'=0
                # (src1 xmm18/xmm17), pp none/F3/F2,
                # W=0 (vscalefps), m-mmmm 00/0F/0F3A,
                # opcode 2D (vscalefsd), dest/src2
                # xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0xED, 0x09, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x28, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xF5, 0x00, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x2D, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x2C, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x2C, 0xC9],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x2C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors (src1, src2, expected bits)
        cases = [
            (pack([3.0, -5.0]), pack([2.9, -1.9]),
             [0x4028000000000000, 0xBFF4000000000000]),
            (pack([1.5, -1.5]), pack([0.0, -0.9]),
             [0x3FF8000000000000, 0xBFE8000000000000]),
            (pack([3.0, -5.0]), pack([-2.1, 10.0]),
             [0x3FD8000000000000, 0xC0B4000000000000]),
            (pack([3.0, -5.0]), pack([1e20, -1e20]),
             [0x7FF0000000000000, 0x8000000000000000]),
            (pack([0.0, -0.0]), pack([5.0, -5.0]), [0, 0x8000000000000000]),
            (pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
             pack([5.0, -5.0]),
             [0x7FF0000000000000, 0xFFF0000000000000]),
            (pack([3.0, -5.0]),
             pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
             [0x7FF0000000000000, 0x8000000000000000]),
            (pack_bits([0x7FF0000000000001, 0xFFF8000000000001]),
             pack([2.0, 2.0]),
             [0x7FF8000000000001, 0xFFF8000000000001]),
            (pack([3.0, -5.0]),
             pack_bits([0x7FF0000000000001, 0xFFF8000000000001]),
             [0x7FF8000000000001, 0xFFF8000000000001]),
            (pack_bits([0x7FF8000000000001, 0x7FF0000000000001]),
             pack_bits([0x7FF8000000000002, 0x7FF8000000000002]),
             [0x7FF8000000000001, 0x7FF8000000000001]),
            (pack_bits([1, 0x000FFFFFFFFFFFFF]), pack([1.0, -1.0]),
             [2, 0x0008000000000000]),
            (pack([3.0, -5.0]),
             pack_bits([1, 0x8000000000000001]),
             [0x4008000000000000, 0xC004000000000000]),
            (pack([1.0, -1.0]), pack([1023.0, -1074.0]),
             [0x7FE0000000000000, 0x8000000000000001]),
            (pack([1.0, -1.0]), pack([1024.0, -1075.0]),
             [0x7FF0000000000000, 0x8000000000000000]),
            (pack([1.5, -1.5]), pack([-1074.0, -1075.0]),
             [2, 0x8000000000000001]),
            (pack([3.0, -5.0]), pack([-1022.0, -1075.0]),
             [0x0028000000000000, 0x8000000000000002]),
            (pack_bits([0, 0x8000000000000000]),
             pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
             [0xFFF8000000000000, 0x8000000000000000]),
            (pack_bits([0x7FF0000000000000, 0xFFF0000000000000]),
             pack_bits([0xFFF0000000000000, 0x7FF0000000000000]),
             [0xFFF8000000000000, 0xFFF0000000000000]),
            (pack_bits([0x7FF0000000000000, 0x4008000000000000]),
             pack_bits([0x7FF8000000000002, 0x7FF8000000000002]),
             [0x7FF8000000000002, 0x7FF8000000000002]),
            (pack([1e300, -1e300]), pack([10.0, -10.0]),
             [0x7ED7E43C8800759C, 0xFD97E43C8800759C]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for s1, s2, want in cases:
                    m = run(mod, BASE, {2: s1, 3: s2, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack_bits(want))
                s1, s2 = pack([3.0, -5.0]), pack([2.9, -1.9])
                m = run(mod, HIGH, {10: s1, 11: s2})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x4028000000000000, 0xBFF4000000000000]))
                m = run(mod, MEM, {2: s1}, {0: 0x1000}, {0x1000: s2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4028000000000000, 0xBFF4000000000000]))
                m = run(mod, MEM16, {2: s1}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: s2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4028000000000000, 0xBFF4000000000000]))
                m = run(mod, ALIAS, {1: s1, 3: s2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4028000000000000, 0xBFF4000000000000]))


if __name__ == "__main__":
    unittest.main()
