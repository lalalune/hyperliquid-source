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


# vmovhlps xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xE8, 0x12, 0xCB]

# Dest low qword is the second source high qword and
# dest high qword is the first source high qword; both
# source low qwords and the old dest are ignored
# (native vectors, sentinel old dest).
S1 = 0x99AABBCCDDEEFF00 << 64 | 0x1122334455667788
S2 = 0xFEDCBA9876543210 << 64 | 0x0123456789ABCDEF
SENTINEL = 0x5A5A5A5A5A5A5A5A << 64 | 0xA5A5A5A5A5A5A5A5
EXPECT = 0x99AABBCCDDEEFF00 << 64 | 0xFEDCBA9876543210


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vmovhlps", ("x", 1), ("x", 3), 2, 8, 4))
                # 3-byte VEX form: W=0 and W=1 (WIG) same
                for raw in ([0xC4, 0xE1, 0x68, 0x12, 0xCB],
                            [0xC4, 0xE1, 0xE8, 0x12, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.width, row.size),
                                     ("vmovhlps", ("x", 1), ("x", 3),
                                      2, 8, 5))
                # vmovhlps xmm9, xmm10, xmm11 (C4, VEX.R/B)
                row = dec(mod, [0xC4, 0x41, 0x28, 0x12, 0xCB])
                self.assertEqual((row.a, row.b, row.cc, row.width),
                                 (("x", 9), ("x", 11), 10, 8))
                # L=1, pp=66/F3/F2 (C5 and C4), m-mmmm
                # 0F38/0F3A/none, opcode 16 (vmovlhps) and
                # 13, the memory form (vmovlps load,
                # mod != 3), legacy 66/F3 prefix or REX
                # before VEX, and the separate EVEX form
                # are rejected.
                for raw in ([0xC5, 0xEC, 0x12, 0xCB],
                            [0xC5, 0xE9, 0x12, 0xCB],
                            [0xC5, 0xEA, 0x12, 0xCB],
                            [0xC5, 0xEB, 0x12, 0xCB],
                            [0xC4, 0xE1, 0x6C, 0x12, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x12, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x12, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x12, 0xCB],
                            [0xC4, 0xE2, 0x68, 0x12, 0xCB],
                            [0xC4, 0xE3, 0x68, 0x12, 0xCB],
                            [0xC4, 0xE0, 0x68, 0x12, 0xCB],
                            [0xC5, 0xE8, 0x16, 0xCB],
                            [0xC5, 0xE8, 0x13, 0xCB],
                            [0xC5, 0xE8, 0x12, 0x48, 0x10],
                            [0xC5, 0xE8, 0x12, 0x08],
                            [0xC4, 0xE1, 0x68, 0x12, 0x48, 0x10],
                            [0x66, 0xC5, 0xE8, 0x12, 0xCB],
                            [0xF3, 0xC5, 0xE8, 0x12, 0xCB],
                            [0x48, 0xC5, 0xE8, 0x12, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x12, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="basic"):
                m = run(mod, CASE, {1: SENTINEL, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            for raw in ([0xC4, 0xE1, 0x68, 0x12, 0xCB],
                        [0xC4, 0xE1, 0xE8, 0x12, 0xCB]):
                with self.subTest(mod=mod.__name__, op="c4-wig",
                                  raw=raw):
                    m = run(mod, raw, {1: SENTINEL, 2: S1, 3: S2})
                    self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x28, 0x12, 0xCB],
                        {9: SENTINEL, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="snan"):
                # Bit-exact copy, sNaN payloads not quieted:
                # both high qwords are sNaN patterns.
                snan = 0xFFF4000000000001 << 64 | 0x7F8000017F800001
                m = run(mod, CASE, {1: SENTINEL, 2: snan, 3: snan})
                self.assertEqual(
                    m.xmm[1],
                    0xFFF4000000000001 << 64 | 0xFFF4000000000001)
            with self.subTest(mod=mod.__name__, op="alias-vvvv"):
                # vmovhlps xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x12, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-rm"):
                # vmovhlps xmm3, xmm2, xmm3
                m = run(mod, [0xC5, 0xE8, 0x12, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-both"):
                # vmovhlps xmm2, xmm2, xmm2: both halves are
                # the one source high qword.
                m = run(mod, [0xC5, 0xE8, 0x12, 0xD2], {2: S1})
                self.assertEqual(
                    m.xmm[2],
                    0x99AABBCCDDEEFF00 << 64 | 0x99AABBCCDDEEFF00)


if __name__ == "__main__":
    unittest.main()
