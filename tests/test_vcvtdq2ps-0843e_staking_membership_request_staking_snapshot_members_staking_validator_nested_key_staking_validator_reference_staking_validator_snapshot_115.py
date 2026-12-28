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


# vcvtdq2ps xmm1, xmm2 unmasked register source
# (EVEX.128.0F.W0 5B /r, native-verified;
# aaa=0, vvvv=1111 reserved; dest is ModRM reg,
# source is ModRM r/m)
CASE = [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA]
# vcvtdq2ps xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x5B, 0xDC]

# Native vectors: signed dword lanes (low to
# high) 1, -2, 16777217, 2147483647 convert to
# floats 1.0, -2.0, 16777216.0 (round to nearest
# even), 2147483648.0; old dest fully overwritten.
# Masked native probes (aaa != 0, rejected here)
# showed unselected lanes keep the old dest
# (merging) or become zero (zeroing); the memory
# source form reads disp8 scaled by 16 and the
# EVEX.b form broadcasts one dword to all lanes.
SRC = 0x7FFFFFFF01000001FFFFFFFE00000001
EXPECTED = 0x4F0000004B800000C00000003F800000
SRC2 = 0x075BCD15FFFFFFFF0000000080000000
EXPECTED2 = 0x4CEB79A3BF80000000000000CF000000
DEST = 0xE7E6E5E4E3E2E1E0D7D6D5D4D3D2D1D0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtdq2ps", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtdq2ps", ("x", 11), ("x", 12), None))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register (native-valid) and
                # EVEX.b memory (native-valid dword
                # broadcast), memory source unmasked
                # and masked (native-valid, disp8
                # scaled by 16), z with aaa=0
                # (native #UD), writemask aaa=1
                # merging and z+aaa=1 zeroing
                # (native-valid masked), EVEX.V'=0
                # and EVEX.vvvv != 1111 (native
                # #UD), EVEX.R'=0 (dest xmm17),
                # EVEX.X=0 with mod=3 (source
                # xmm18), EVEX.W=1 (vcvtqq2ps),
                # pp=66 (vcvtps2dq) and pp=F3
                # (vcvttps2dq), pp=F2 (native #UD),
                # m-mmmm 0F38/00/0F3A (native #UD),
                # opcode 5A, reserved EVEX bits
                # incl. EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x28, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5B, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0x09],
                            [0x62, 0xF1, 0x7C, 0x09, 0x5B, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0x49, 0x01],
                            [0x62, 0xF1, 0x7C, 0x88, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x09, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x89, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x5B, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF5, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x5B, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECTED)
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, CASE, {1: DEST, 2: SRC2})
                self.assertEqual(m.xmm[1], EXPECTED2)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECTED2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECTED)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source register xmm1
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECTED)


if __name__ == "__main__":
    unittest.main()
