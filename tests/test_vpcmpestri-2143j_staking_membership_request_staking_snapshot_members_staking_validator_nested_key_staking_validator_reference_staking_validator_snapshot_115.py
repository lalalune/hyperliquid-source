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


# vpcmpestri xmm1, xmm2, imm8 encoding (3-byte VEX, 66 0F3A 61)
def enc(imm):
    return [0xC4, 0xE3, 0x79, 0x61, 0xCA, imm]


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
                                 ("vpcmpestri", ("x", 1), ("x", 2), 8, 6, 16))
                # VEX.W=1 ignored (WIG, native-verified)
                row = dec(mod, [0xC4, 0xE3, 0xF9, 0x61, 0xCA, 0x08])
                self.assertEqual((row.op, row.a, row.b, row.target),
                                 ("vpcmpestri", ("x", 1), ("x", 2), 8))
                # vpcmpestri xmm11, xmm9, 0x48 (VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x43, 0x79, 0x61, 0xD9, 0x48])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 11), ("x", 9), 0x48))
                # vpcmpestri xmm1, [rax+16], 0 (mem src, disp8 unscaled)
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x61, 0x48, 0x10, 0x00])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.target, row.size),
                                 ("vpcmpestri", ("x", 1), "m", 16, 0, 7))
                # L=1, pp none/F3/F2, m-mmmm 0F/0F38/none,
                # VEX.vvvv != 1111 (native #UD), opcodes
                # 60 (mask)/62/63 (implicit), legacy prefix
                # or REX before VEX, and EVEX are rejected.
                for raw in ([0xC4, 0xE3, 0x7D, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x78, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x7A, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x7B, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE1, 0x79, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE2, 0x79, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE0, 0x79, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x71, 0x61, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x60, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x62, 0xCA, 0x08],
                            [0xC4, 0xE3, 0x79, 0x63, 0xCA, 0x08],
                            [0x66, 0xC4, 0xE3, 0x79, 0x61, 0xCA, 0x08],
                            [0x48, 0xC4, 0xE3, 0x79, 0x61, 0xCA, 0x08],
                            [0x62, 0xF2, 0x7D, 0x08, 0x61, 0xCA, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: (imm, src1, src2, len1, len2, ecx,
        # cf, zf, sf, of); PF/AF always cleared.
        cases = [
            (0x00, "abc", "xby", 3, 3, 1, True, True, True, False),
            (0x00, "abc", "xyz", 3, 3, 16, False, True, True, False),
            (0x00, "abc", "xbyzzzzzzzzzzzzz", 3, 16, 1,
             True, False, True, False),
            (0x00, "abc", "xby", 20, 20, 1, True, False, False, False),
            (0x00, "abc", "xby", 0xFFFFFFFD, 0xFFFFFFFD, 1,
             True, True, True, False),
            (0x00, "abc", "xby", 0, 3, 16, False, True, True, False),
            (0x40, "abc", "xbya", 3, 4, 3, True, True, True, False),
            (0x08, "abc", "abc", 3, 3, 0, True, True, True, True),
            (0x08, "abc", "axc", 3, 3, 0, True, True, True, True),
            (0x48, "abc", "axc", 3, 3, 15, True, True, True, True),
            (0x88, "abc", "axc", 3, 3, 0, True, True, True, True),
            (0xC8, "abc", "axc", 3, 3, 15, True, True, True, True),
            (0x18, "abc", "axc", 3, 3, 1, True, True, True, False),
            (0x28, "abc", "axc", 3, 3, 0, True, True, True, True),
            (0x38, "abc", "axc", 3, 3, 1, True, True, True, False),
            (0x0C, "bc", "abcd", 2, 4, 1, True, True, True, False),
            (0x0C, "cb", "abcd", 2, 4, 16, False, True, True, False),
            (0x0C, "", "abcd", 0, 4, 0, True, True, True, True),
            (0x04, "az", "m", 2, 1, 0, True, True, True, True),
            (0x04, "az", "A", 2, 1, 16, False, True, True, False),
        ]
        for mod in MODS:
            for imm, left, right, len1, len2, ecx, cf, zf, sf, of in cases:
                with self.subTest(mod=mod.__name__, imm=imm,
                                  left=left, right=right):
                    m = run(mod, enc(imm),
                            {1: pack(left), 2: pack(right)},
                            {0: len1, 2: len2,
                             1: 0xDEADBEEF00000000})
                    # ECX index, RCX upper bits zeroed
                    self.assertEqual(m.regs[1], ecx)
                    self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf, m.af),
                                     (cf, zf, sf, of, False, False))
                    self.assertEqual(m.xmm[1], pack(left))
                    self.assertEqual(m.xmm[2], pack(right))
            with self.subTest(mod=mod.__name__, op="uword"):
                m = run(mod, enc(0x01),
                        {1: pack16([0x1234, 0x00FF]),
                         2: pack16([0x9999, 0x1234])},
                        {0: 2, 2: 2})
                self.assertEqual(m.regs[1], 1)
                self.assertEqual((m.cf, m.zf, m.sf, m.of),
                                 (True, True, True, False))
            with self.subTest(mod=mod.__name__, op="sbyte"):
                m = run(mod, enc(0x02),
                        {1: 0x7F80, 2: 0x80}, {0: 2, 2: 1})
                self.assertEqual(m.regs[1], 0)
                self.assertTrue(m.of)
            with self.subTest(mod=mod.__name__, op="sword"):
                m = run(mod, enc(0x03),
                        {1: pack16([0x8000, 0x7FFF]),
                         2: pack16([0x8000])},
                        {0: 2, 2: 1})
                self.assertEqual(m.regs[1], 0)
                self.assertTrue(m.of)
            with self.subTest(mod=mod.__name__, op="mem-src"):
                # vpcmpestri xmm1, [rbx+16], 0 (rbx base so
                # EAX stays the explicit first length)
                m = run(mod, [0xC4, 0xE3, 0x79, 0x61, 0x4B, 0x10, 0x00],
                        {1: pack("abc")},
                        {0: 3, 2: 3, 3: 0x1000},
                        {0x1010: pack("xby")})
                self.assertEqual(m.regs[1], 1)
                self.assertTrue(m.cf)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x79, 0x61, 0xD9, 0x48],
                        {11: pack("abc"), 9: pack("axc")},
                        {0: 3, 2: 3})
                self.assertEqual(m.regs[1], 15)


if __name__ == "__main__":
    unittest.main()
