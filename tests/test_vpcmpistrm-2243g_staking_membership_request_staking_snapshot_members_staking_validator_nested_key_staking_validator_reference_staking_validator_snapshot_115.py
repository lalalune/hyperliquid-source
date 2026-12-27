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


# vpcmpistrm xmm1, xmm2, imm8 encoding (3-byte VEX, 66 0F3A 62)
def enc(imm):
    return [0xC4, 0xE3, 0x79, 0x62, 0xCA, imm]


def pack(text):
    return int.from_bytes(text.encode().ljust(16, b"\x00"), "little")


def pack16(values):
    return sum(value << (16 * i) for i, value in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, enc(0x08))
                self.assertEqual((row.op, row.a, row.b, row.target,
                                  row.size, row.width),
                                 ("vpcmpistrm", ("x", 1), ("x", 2), 8, 6, 16))
                # VEX.W=1 ignored (WIG, native-verified)
                row = dec(mod, [0xC4, 0xE3, 0xF9, 0x62, 0xCA, 0x08])
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("vpcmpistrm", ("x", 1), ("x", 2), 8))
                # vpcmpistrm xmm11, xmm9, 0x48 (VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x43, 0x79, 0x62, 0xD9, 0x48])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 11), ("x", 9), 0x48))
                # vpcmpistrm xmm1, [rax+16], 0 (mem src, disp8 unscaled)
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x62, 0x48, 0x10, 0x00])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.target, row.size),
                                 ("vpcmpistrm", ("x", 1), "m", 16, 0, 7))
                # L=1, pp none/F3/F2, m-mmmm 0F/0F38/none,
                # VEX.vvvv != 1111 (native #UD), opcodes
                # 63 (index)/60/61 (explicit), legacy prefix
                # or REX before VEX, and EVEX are rejected.
                for raw in ([0xC4, 0xE3, 0x7D, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x78, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x7A, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x7B, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE1, 0x79, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE2, 0x79, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE0, 0x79, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x71, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x60, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x63, 0xCA, 0x08],
                            [0x66, 0xC4, 0xE3, 0x79, 0x62, 0xCA, 0x08],
                            [0x48, 0xC4, 0xE3, 0x79, 0x62, 0xCA, 0x08],
                            [0x62, 0xF2, 0x7D, 0x08, 0x62, 0xCA, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: (imm, src1, src2, xmm0 mask, cf, zf,
        # sf, of); PF/AF always cleared, ECX unchanged.  Sources
        # are null-padded, so implicit lengths are the string
        # lengths (16 for a full 16-byte source with no null).
        # EAX/EDX are set to garbage below and must be ignored.
        cases = [
            (0x00, 'abc', 'xby', 0x2, True, True, True, False),
            (0x00, 'abc', 'xyz', 0x0, False, True, True, False),
            (0x00, 'abc', 'xbyzzzzzzzzzzzzz', 0x2, True, False, True, False),
            (0x00, 'abcdefghijklmnop', 'xbyzzzzzzzzzzzzz', 0x2, True, False, False, False),
            (0x00, '', 'abc', 0x0, False, True, True, False),
            (0x00, 'abc', '', 0x0, False, True, True, False),
            (0x40, 'abc', 'xbya', 0xff00ff00, True, True, True, False),
            (0x08, 'abc', 'abc', 0xffff, True, True, True, True),
            (0x08, 'abc', 'axc', 0xfffd, True, True, True, True),
            (0x48, 'abc', 'axc', 0xffffffffffffffffffffffffffff00ff, True, True, True, True),
            (0x88, 'abc', 'axc', 0xfffd, True, True, True, True),
            (0xc8, 'abc', 'axc', 0xffffffffffffffffffffffffffff00ff, True, True, True, True),
            (0x18, 'abc', 'axc', 0x2, True, True, True, False),
            (0x58, 'abc', 'axc', 0xff00, True, True, True, False),
            (0x28, 'abc', 'axc', 0xfffd, True, True, True, True),
            (0x68, 'abc', 'axc', 0xffffffffffffffffffffffffffff00ff, True, True, True, True),
            (0x28, 'abc', 'xyz', 0xfff8, True, True, True, False),
            (0x38, 'abc', 'axc', 0xfffa, True, True, True, False),
            (0x38, 'hello', 'hell', 0xffe0, True, True, True, False),
            (0x78, 'hello', 'hell', 0xffffffffffffffffffffff0000000000, True, True, True, False),
            (0x0c, 'bc', 'abcd', 0x2, True, True, True, False),
            (0x0c, 'cb', 'abcd', 0x0, False, True, True, False),
            (0x0c, '', 'abcd', 0xffff, True, True, True, True),
            (0x0c, 'abc', 'abcabcabcabcabca', 0x9249, True, False, True, True),
            (0x4c, 'abc', 'abcabcabcabcabca', 0xff0000ff0000ff0000ff0000ff0000ff, True, False, True, True),
            (0x04, 'az', 'm', 0x1, True, True, True, True),
            (0x04, 'az', 'A', 0x0, False, True, True, False),
            (0x44, 'az', 'm', 0xff, True, True, True, True),
        ]
        for mod in MODS:
            for imm, left, right, mask, cf, zf, sf, of in cases:
                with self.subTest(mod=mod.__name__, imm=imm,
                                  left=left, right=right):
                    m = run(mod, enc(imm),
                            {0: (1 << 128) - 1,
                             1: pack(left), 2: pack(right)},
                            {0: 999, 2: 888, 1: 0x12345678})
                    # xmm0 mask fully overwritten, ECX unchanged
                    self.assertEqual(m.xmm[0], mask)
                    self.assertEqual(m.regs[1], 0x12345678)
                    self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf, m.af),
                                     (cf, zf, sf, of, False, False))
                    self.assertEqual(m.xmm[1], pack(left))
                    self.assertEqual(m.xmm[2], pack(right))
            with self.subTest(mod=mod.__name__, op="uword"):
                m = run(mod, enc(0x01),
                        {1: pack16([0x1234, 0x00FF]),
                         2: pack16([0x9999, 0x1234])},
                        {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0x2)
                self.assertEqual((m.cf, m.zf, m.sf, m.of),
                                 (True, True, True, False))
            with self.subTest(mod=mod.__name__, op="uword-byte-mask"):
                m = run(mod, enc(0x41),
                        {1: pack16([0x1234, 0x00FF]),
                         2: pack16([0x9999, 0x1234])},
                        {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0xFFFF0000)
            with self.subTest(mod=mod.__name__, op="sbyte"):
                m = run(mod, enc(0x02),
                        {1: 0x7F80, 2: 0x80}, {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0x1)
                self.assertTrue(m.of)
            with self.subTest(mod=mod.__name__, op="sbyte-byte-mask"):
                m = run(mod, enc(0x42),
                        {1: 0x7F80, 2: 0x80}, {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0xFF)
            with self.subTest(mod=mod.__name__, op="sword"):
                m = run(mod, enc(0x03),
                        {1: pack16([0x8000, 0x7FFF]),
                         2: pack16([0x8000])},
                        {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0x1)
                self.assertTrue(m.of)
            with self.subTest(mod=mod.__name__, op="sword-word-mask"):
                m = run(mod, enc(0x43),
                        {1: pack16([0x8000, 0x7FFF]),
                         2: pack16([0x8000])},
                        {0: 999, 2: 888})
                self.assertEqual(m.xmm[0], 0xFFFF)
            with self.subTest(mod=mod.__name__, op="mem-src"):
                # vpcmpistrm xmm1, [rbx+16], 0
                m = run(mod, [0xC4, 0xE3, 0x79, 0x62, 0x4B, 0x10, 0x00],
                        {1: pack("abc")},
                        {3: 0x1000},
                        {0x1010: pack("xby")})
                self.assertEqual(m.xmm[0], 0x2)
                self.assertTrue(m.cf)
            with self.subTest(mod=mod.__name__, op="src-in-xmm0"):
                # vpcmpistrm xmm0, xmm2, 0: source read before
                # xmm0 is overwritten with the mask
                m = run(mod, [0xC4, 0xE3, 0x79, 0x62, 0xC2, 0x00],
                        {0: pack("abc"), 2: pack("xby")})
                self.assertEqual(m.xmm[0], 0x2)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x79, 0x62, 0xD9, 0x48],
                        {11: pack("abc"), 9: pack("axc")})
                self.assertEqual(m.xmm[0],
                                 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF00FF)


if __name__ == "__main__":
    unittest.main()
