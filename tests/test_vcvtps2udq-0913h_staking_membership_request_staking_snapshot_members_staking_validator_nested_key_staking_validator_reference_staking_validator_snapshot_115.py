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


# vcvtps2udq xmm1, xmm2 (EVEX.128.0F.W0 79 /r,
# native-verified; dest is ModRM reg, source is
# ModRM r/m, EVEX.vvvv reserved 1111)
CASE = [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA]
# vcvtps2udq xmm11, xmm12 (high registers)
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x79, 0xDC]

# Native vectors (source float bits -> unsigned
# dwords, low lane first): ties to even 0.5/1.5/
# 2.5/3.5 -> 0/2/2/4; -0.5 -> 0 but -0.6 and
# -1.5 -> 0xFFFFFFFF indefinite, -0.0 -> 0;
# qNaN/sNaN/+inf/-inf -> 0xFFFFFFFF; 2**31 ->
# 0x80000000, largest float below 2**32
# (0x4F7FFFFF = 4294967040) -> 0xFFFFFF00, 2**32
# -> 0xFFFFFFFF, subnormal -> 0.  Flags preserved
# natively; masked merging kept old dest lanes
# and zeroing cleared them (rejected at decode).
DEST = 0xE7E6E5E4E3E2E1E0D7D6D5D4D3D2D1D0
VECTORS = (
    (0x40600000402000003FC000003F000000,
     0x00000004000000020000000200000000),
    (0x80000000BFC00000BF19999ABF000000,
     0x00000000FFFFFFFFFFFFFFFF00000000),
    (0xFF8000007F8000007F8000017FC00000,
     0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
    (0x000000014F8000004F7FFFFF4F000000,
     0x00000000FFFFFFFFFFFFFF0080000000),
    (0x40A00000408000004040000040000000,
     0x00000005000000040000000300000002),
)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vcvtps2udq", ("x", 1),
                                  ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvtps2udq", ("x", 11),
                                  ("x", 12)))
                # L'L=01/10 ymm/zmm and L'L=11
                # (native #UD), EVEX.b register
                # source and broadcast memory
                # source, z with aaa=0 (native
                # #UD), aaa=1 merging and z+aaa=1
                # zeroing, EVEX.V'=0 and
                # EVEX.vvvv != 1111 (native #UD),
                # EVEX.W=1, pp 66/F3/F2 (separate
                # variants), m-mmmm 0F38/00/0F3A
                # (native #UD), opcode 78 (truncating
                # form) and 7A (native #UD),
                # reserved EVEX bits incl.
                # EVEX.U=0, EVEX.R'=0 (dest xmm17),
                # EVEX.X=0 register source (source
                # xmm18), memory source [rcx] and
                # [rcx+16] disp8=1 scaled by 16,
                # and a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x28, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x79, 0x09],
                            [0x62, 0xF1, 0x7C, 0x88, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x09, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x89, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x79, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x79, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF5, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x79, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x79, 0x09],
                            [0x62, 0xF1, 0x7C, 0x08, 0x79, 0x49, 0x01],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, want in VECTORS:
                    m = run(mod, CASE, {1: DEST, 2: src})
                    self.assertEqual(m.xmm[1], want)
                    self.assertEqual(m.xmm[2], src)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
            with self.subTest(mod=mod.__name__, op="high"):
                src, want = VECTORS[-1]
                m = run(mod, HIGH, {11: DEST, 12: src})
                self.assertEqual(m.xmm[11], want)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source xmm1
                src, want = VECTORS[-1]
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xC9],
                        {1: src})
                self.assertEqual(m.xmm[1], want)


if __name__ == "__main__":
    unittest.main()
