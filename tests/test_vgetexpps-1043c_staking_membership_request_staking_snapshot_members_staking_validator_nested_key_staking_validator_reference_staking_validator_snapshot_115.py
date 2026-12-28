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



BASE = [0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCA]  # vgetexpps xmm1, xmm2
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x42, 0xCA]  # xmm9, xmm10
MEM = [0x62, 0xF2, 0x7D, 0x08, 0x42, 0x08]  # xmm1, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x08, 0x42, 0x48, 0x01]  # [rax+16]
SIB = [0x62, 0xB2, 0x7D, 0x08, 0x42, 0x0C, 0x01]  # [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x08, 0x42, 0xC9]  # xmm1, xmm1


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexpps", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 0, None, 1, 0, False)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # vvvv != 1111, pp none/F3/F2, W=1,
                # m-mmmm 00/0F/0F3A, opcode 43,
                # dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x28, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x68, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0x42, 0xCA],
                            [0x62, 0xF2, 0x75, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x05, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x08, 0x42, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x42, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x43, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x42, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x42, 0xC9],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors
        cases = [
            (pack([1.0, 2.0, 3.0, 0.5]), pack([0.0, 1.0, 1.0, -1.0])),
            (pack([-8.0, 0.25, 100.0, -0.0]),
             pack_bits([0x40400000, 0xC0000000, 0x40C00000, 0xFF800000])),
            (pack_bits([0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001]),
             pack_bits([0x7F800000, 0x7F800000, 0x7FC00001, 0x7FC00001])),
            (pack_bits([0x00000001, 0x007FFFFF, 0x00400000, 0x00800000]),
             pack([-149.0, -127.0, -127.0, -126.0])),
            (pack_bits([0x7F7FFFFF, 0x3FFFFFFF, 0xFF800001, 0x00000000]),
             pack_bits([0x42FE0000, 0x00000000, 0xFFC00001, 0xFF800000])),
            (pack_bits([0xBF800000, 0x7E800000, 0x00800001, 0x80000001]),
             pack([0.0, 126.0, -126.0, -149.0])),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, want in cases:
                    m = run(mod, BASE, {2: src, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], want)
                m = run(mod, HIGH, {10: cases[0][0]})
                self.assertEqual(m.xmm[9], cases[0][1])
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: cases[1][0]})
                self.assertEqual(m.xmm[1], cases[1][1])
                m = run(mod, MEM16, {}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: cases[3][0]})
                self.assertEqual(m.xmm[1], cases[3][1])
                m = run(mod, ALIAS, {1: cases[2][0]})
                self.assertEqual(m.xmm[1], cases[2][1])


if __name__ == "__main__":
    unittest.main()
