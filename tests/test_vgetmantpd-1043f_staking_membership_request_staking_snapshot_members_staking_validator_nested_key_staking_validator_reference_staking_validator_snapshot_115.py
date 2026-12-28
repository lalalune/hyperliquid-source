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


# vgetmantpd xmm1, xmm3, 0x00 (EVEX.128.66.0F3A.W1
# 26 /r ib, native-verified; dest ModRM reg, src
# ModRM r/m, imm8 last, EVEX.vvvv=1111)
CASE = [0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, 0x00]
# vgetmantpd xmm11, xmm12, 0x23 (high registers)
HIGH = [0x62, 0x53, 0xFD, 0x08, 0x26, 0xDC, 0x23]
# Native vectors (imm8, src low/high float64 bits,
# result low/high bits): imm8[1:0] interval
# 0 [1,2), 1 [0.5,2) by exponent parity, 2 [0.5,1),
# 3 [0.75,1.5); imm8[3:2] sign 0 src, 1 zero,
# 2/3 negative nonzero -> QNaN; imm8[7:4] ignored.
VECTORS = [(0x00, 0x4008000000000000, 0xC018000000000000,
            0x3FF8000000000000, 0xBFF8000000000000),
           (0x01, 0x4000000000000000, 0x4029000000000000,
            0x3FE0000000000000, 0x3FE9000000000000),
           (0x01, 0x4018000000000000, 0x3FE8000000000000,
            0x3FF8000000000000, 0x3FE8000000000000),
           (0x02, 0x4018000000000000, 0xBFF8000000000000,
            0x3FE8000000000000, 0xBFE8000000000000),
           (0x03, 0x3FF8000000000000, 0x7E37E43C8800759C,
            0x3FE8000000000000, 0x3FF7E43C8800759C),
           (0x03, 0x4029000000000000, 0x3FE0000000000000,
            0x3FE9000000000000, 0x3FF0000000000000),
           (0x04, 0xC018000000000000, 0x8000000000000000,
            0x3FF8000000000000, 0x3FF0000000000000),
           (0x08, 0xC018000000000000, 0x8000000000000000,
            0xFFF8000000000000, 0xBFF0000000000000),
           (0x0C, 0xC018000000000000, 0x8000000000000000,
            0xFFF8000000000000, 0x3FF0000000000000),
           (0x08, 0xFFF0000000000000, 0x7FF0000000000000,
            0xFFF8000000000000, 0x3FF0000000000000),
           (0x00, 0x0000000000000000, 0xFFF0000000000000,
            0x3FF0000000000000, 0xBFF0000000000000),
           (0x00, 0x7FF0000000000001, 0x7FF8123456789ABC,
            0x7FF8000000000001, 0x7FF8123456789ABC),
           (0x0C, 0xFFF0000000000001, 0xFFF8123456789ABC,
            0xFFF8000000000001, 0xFFF8123456789ABC),
           (0x00, 0x000FFFFFFFFFFFFF, 0x0000000000000001,
            0x3FFFFFFFFFFFFFFE, 0x3FF0000000000000),
           (0x01, 0x000FFFFFFFFFFFFF, 0x0010000000000000,
            0x3FEFFFFFFFFFFFFE, 0x3FF0000000000000),
           (0x02, 0x0000000000000001, 0x0010000000000000,
            0x3FE0000000000000, 0x3FE0000000000000),
           (0x03, 0x000FFFFFFFFFFFFF, 0x3FF8000000000000,
            0x3FEFFFFFFFFFFFFE, 0x3FE8000000000000),
           (0xFF, 0xC018000000000000, 0x4008000000000000,
            0xFFF8000000000000, 0x3FE8000000000000),
           (0x10, 0x4008000000000000, 0xC018000000000000,
            0x3FF8000000000000, 0xBFF8000000000000),
           (0x00, 0x7E37E43C8800759C, 0xC029000000000000,
            0x3FF7E43C8800759C, 0xBFF9000000000000),
           (0x04, 0x8000000000000001, 0x800FFFFFFFFFFFFF,
            0x3FF0000000000000, 0x3FFFFFFFFFFFFFFE)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vgetmantpd", ("x", 1), ("x", 3),
                                  0x00, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vgetmantpd", ("x", 11), ("x", 12),
                                  0x23))
                # L'L=01/10 (256/512-bit, native-valid),
                # L'L=11 (native #UD), EVEX.b register
                # and EVEX.b memory broadcast
                # (native-valid), memory src
                # [rcx]/[rcx+32]/[rcx-32] (native-valid,
                # disp8 scaled by 16), z (native #UD),
                # aaa masked with/without z
                # (native-valid), EVEX.V'=0 and
                # vvvv != 1111 (native #UD),
                # EVEX.R'=0 (dest xmm17), src xmm19,
                # pp none/F3/F2, m-mmmm 0F/00,
                # reserved EVEX bits incl. EVEX.U=0,
                # and a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF3, 0xFD, 0x28, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x48, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x68, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x18, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x18, 0x26, 0x09, 0x00],
                            [0x62, 0xF3, 0xFD, 0x08, 0x26, 0x09, 0x00],
                            [0x62, 0xF3, 0xFD, 0x08, 0x26, 0x49, 0x02, 0x00],
                            [0x62, 0xF3, 0xFD, 0x08, 0x26, 0x49, 0xFE, 0x00],
                            [0x62, 0xF3, 0xFD, 0x88, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x09, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x89, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFD, 0x00, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xE3, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xB3, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFC, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFE, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xFF, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF1, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF0, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF7, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x62, 0xF3, 0xF9, 0x08, 0x26, 0xCB, 0x00],
                            [0x66, 0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, 0x00],
                            [0x48, 0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for imm8, lo, hi, exp_lo, exp_hi in VECTORS:
                with self.subTest(mod=mod.__name__, imm8=imm8,
                                  lo=hex(lo)):
                    raw = [0x62, 0xF3, 0xFD, 0x08, 0x26, 0xCB, imm8]
                    m = run(mod, raw,
                            {1: (1 << 128) - 1,
                             3: lo | hi << 64})
                    self.assertEqual(m.xmm[1],
                                     exp_lo | exp_hi << 64)
            with self.subTest(mod=mod.__name__, op="flags"):
                src = 0x4008000000000000 | 0xC018000000000000 << 64
                m = run(mod, CASE, {3: src})
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(
                    m.xmm[1],
                    0x3FF8000000000000 | 0xBFF8000000000000 << 64)
            with self.subTest(mod=mod.__name__, op="high"):
                src = 0x4008000000000000 | 0xC018000000000000 << 64
                m = run(mod, HIGH, {12: src})
                self.assertEqual(
                    m.xmm[11],
                    0x3FE8000000000000 | 0xBFE8000000000000 << 64)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases src
                raw = [0x62, 0xF3, 0xFD, 0x08, 0x26, 0xDB, 0x02]
                src = 0x4018000000000000 | 0xBFF8000000000000 << 64
                m = run(mod, raw, {3: src})
                self.assertEqual(
                    m.xmm[3],
                    0x3FE8000000000000 | 0xBFE8000000000000 << 64)


if __name__ == "__main__":
    unittest.main()
