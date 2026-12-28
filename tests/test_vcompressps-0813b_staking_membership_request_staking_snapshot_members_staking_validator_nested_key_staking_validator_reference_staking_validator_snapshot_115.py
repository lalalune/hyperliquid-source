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


# vcompressps xmm1, xmm2 unmasked register dest
# (EVEX.128.66.0F38.W0 8A /r, native-verified;
# aaa=0, vvvv=1111 reserved; dest is ModRM r/m,
# source is ModRM reg)
CASE = [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xD1]
# vcompressps xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x8A, 0xE3]

# Native vectors: source bytes 78 56 34 12 00 00
# 00 80 01 00 00 00 00 00 f0 7f (low to high), four
# dwords; unmasked (all-ones selector) all lanes
# are selected and packed in order, so dest =
# source unchanged and old dest fully overwritten.
# Masked native probes (aaa != 0, rejected here)
# showed selected dwords pack to low dest lanes
# (mask bit1 alone puts the second source dword
# in the low lane; selector 0101 packs dwords 0
# and 2 into lanes 0 and 1), merging keeps unfilled dest
# lanes and zeroing clears them; the memory-dest
# form stores only selected dwords, disp8 x4.
SRC = 0x7ff00000000000018000000012345678
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcompressps", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcompressps", ("x", 11), ("x", 12), None))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register and memory dest (native
                # #UD, no broadcast), memory dest
                # unmasked and masked (native-valid
                # compress-store, disp8 scaled by
                # 8), z with aaa=0 (native #UD),
                # selector aaa=1 merging and
                # z+aaa=1 zeroing (native-valid
                # masked), EVEX.V'=0 and EVEX.vvvv
                # != 1111 (native #UD), EVEX.R'=0
                # (source xmm18), EVEX.X=0 with
                # mod=3 (dest xmm17), EVEX.W=1
                # (vcompresspd), pp F3/F2/none,
                # m-mmmm 0F/00/0F3A (native #UD),
                # opcode 88 (vexpandps) and 8B
                # (vpcompressd), reserved EVEX bits
                # incl. EVEX.U=0, and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x48, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x68, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x18, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x18, 0x8A, 0x11],
                            [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0x11],
                            [0x62, 0xF2, 0x7D, 0x09, 0x8A, 0x11],
                            [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0x51, 0x04],
                            [0x62, 0xF2, 0x7D, 0x88, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x09, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x89, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x00, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x75, 0x08, 0x8A, 0xD1],
                            [0x62, 0xE2, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xB2, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF0, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF3, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x88, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x8B, 0xD1],
                            [0x62, 0xF6, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x79, 0x08, 0x8A, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC})
                self.assertEqual(m.xmm[1], SRC)
                self.assertEqual(m.xmm[2], SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC})
                self.assertEqual(m.xmm[11], SRC)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source register xmm1
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x8A, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], SRC)


if __name__ == "__main__":
    unittest.main()
