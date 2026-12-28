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


# vcvttpd2udq xmm1, xmm2 (EVEX.128.0F.W1 78 /r,
# pp=00, unmasked, native-verified)
CASE = [0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA]
# vcvttpd2udq xmm11, xmm12 (high registers)
HIGH = [0x62, 0x51, 0xFC, 0x08, 0x78, 0xDC]
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
SNAN = struct.unpack("<d", struct.pack(
    "<Q", 0x7FF4000000000001))[0]
# Native vectors: (pair, expected low 64 bits);
# dest bits 127:64 are zeroed in every case.
VECTORS = [((2.9, 3.9), 0x0000000300000002),
           ((-0.9, 2147483648.0), 0x8000000000000000),
           ((-1.0, -1.9), 0xFFFFFFFFFFFFFFFF),
           ((4294967295.9, 4294967296.0),
            0xFFFFFFFFFFFFFFFF),
           ((0.0, -0.0), 0),
           ((1.999, 16777216.0), 0x0100000000000001),
           ((2.5, -2.5), 0xFFFFFFFF00000002),
           ((float("inf"), float("-inf")),
            0xFFFFFFFFFFFFFFFF),
           ((float("nan"), 100.9), 0x00000064FFFFFFFF),
           ((SNAN, float("nan")), 0xFFFFFFFFFFFFFFFF),
           ((4294967295.0, 0.5), 0x00000000FFFFFFFF)]


def pack(pair):
    return struct.unpack("<QQ", struct.pack("<dd", *pair))[0] | (
        struct.unpack("<QQ", struct.pack("<dd", *pair))[1] << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vcvttpd2udq", ("x", 1),
                                  ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvttpd2udq", ("x", 11),
                                  ("x", 12)))
                # source xmm10 (EVEX.B inverted)
                row = dec(mod, [0x62, 0xD1, 0xFC, 0x08,
                                0x78, 0xCA])
                self.assertEqual(row.b, ("x", 10))
                # mem128 [rcx] and [rcx+16] disp8=1
                row = dec(mod, [0x62, 0xF1, 0xFC, 0x08,
                                0x78, 0x09])
                self.assertEqual(row.b[0], "m")
                row = dec(mod, [0x62, 0xF1, 0xFC, 0x08,
                                0x78, 0x49, 0x01])
                self.assertEqual((row.size, row.b[4]),
                                 (7, 16))
                # L'L=01/10 (ymm/zmm source) and
                # L'L=11 (native #UD), EVEX.b
                # register SAE / memory broadcast,
                # z with aaa=0 (native #UD), aaa=1
                # and z+aaa=1 (masked), EVEX.V'=0
                # (native #UD), EVEX.R'=0 (dest
                # xmm17), EVEX.X=0 register source
                # (source xmm16-31), EVEX.W=0,
                # pp=66/F3/F2, m-mmmm 0F38/00/0F3A,
                # vvvv != 1111, U=0, opcode 79
                # (rounding sibling) / 77, reserved
                # P0 bit, legacy 66 prefix or REX
                for raw in ([0x62, 0xF1, 0xFC, 0x28, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x48, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x68, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x18, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x18, 0x78, 0x09],
                            [0x62, 0xF1, 0xFC, 0x88, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x09, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x89, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x00, 0x78, 0xCA],
                            [0x62, 0xE1, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xB1, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFF, 0x08, 0x78, 0xCA],
                            [0x62, 0xF2, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF0, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF3, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xF4, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xF8, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x77, 0xCA],
                            [0x62, 0xF9, 0xFC, 0x08, 0x78, 0xCA],
                            [0x66, 0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA],
                            [0x48, 0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for pair, expected in VECTORS:
                    m = run(mod, CASE,
                            {1: DEST, 2: pack(pair)})
                    self.assertEqual(m.xmm[1], expected)
                    self.assertEqual(m.xmm[2], pack(pair))
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH,
                        {11: DEST, 12: pack((2.9, 3.9))})
                self.assertEqual(m.xmm[11], 0x0000000300000002)
            with self.subTest(mod=mod.__name__, op="src10"):
                m = run(mod, [0x62, 0xD1, 0xFC, 0x08, 0x78, 0xCA],
                        {1: DEST, 10: pack((2.9, 3.9))})
                self.assertEqual(m.xmm[1], 0x0000000300000002)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x78, 0xC9],
                        {1: pack((2.9, 3.9))})
                self.assertEqual(m.xmm[1], 0x0000000300000002)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x78, 0x09],
                        {1: DEST}, regs={1: 0x1000},
                        mem={0x1000: pack((2.9, 3.9))})
                self.assertEqual(m.xmm[1], 0x0000000300000002)
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x78,
                              0x49, 0x01],
                        {1: DEST}, regs={1: 0x1000},
                        mem={0x1010: pack((100.9, -0.9))})
                self.assertEqual(m.xmm[1], 0x0000000000000064)


if __name__ == "__main__":
    unittest.main()
