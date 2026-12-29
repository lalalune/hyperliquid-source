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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine



# vrcp14sd xmm1{k2}, xmm2, xmm3 merging
BASE = [0x62, 0xF2, 0xED, 0x0A, 0x4D, 0xCB]
ZEROING = [0x62, 0xF2, 0xED, 0x8A, 0x4D, 0xCB]  # xmm1{k2}{z}
HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x4D, 0xCB]  # xmm9{k7}, xmm10, xmm11
ALIAS1 = [0x62, 0xF2, 0xF5, 0x0A, 0x4D, 0xCB]  # xmm1{k2}, xmm1, xmm3
ALIAS2 = [0x62, 0xF2, 0xED, 0x0A, 0x4D, 0xC9]  # xmm1{k2}, xmm2, xmm1
SRC12 = [0x62, 0xF2, 0xE5, 0x0A, 0x4D, 0xCB]  # xmm1{k2}, xmm3, xmm3
MERGE_HI = 0xFEDCBA9876543210


def pack2(lo, hi):
    return lo | (hi << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size, row.width),
                    ("vrcp14sd", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, ZEROING)
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                for ll in (0x2A, 0x4A, 0xAA, 0xCA):  # L'L=01/10 LIG
                    self.assertEqual(dec(mod, [0x62, 0xF2, 0xED, ll, 0x4D, 0xCB]).op, "vrcp14sd")
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                # unmasked, z without mask, L'L=11,
                # EVEX.b reg/mem, V'=0 (src1 above
                # xmm15), pp none/F3/F2, W=0 (masked
                # vrcp14ss), m-mmmm 00/0F/0F3A, opcode
                # 4C (vrcp14pd), dest/src2 xmm17/19,
                # memory source, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x6A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x1A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x19, 0x4D, 0x08],
                            [0x62, 0xF2, 0xED, 0x02, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x4C, 0xCB],
                            [0x62, 0xE2, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x4D, 0x08],
                            [0x62, 0xF2, 0xED, 0x89, 0x4D, 0x48, 0x01],
                            [0x66, 0x62, 0xF2, 0xED, 0x0A, 0x4D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x0A, 0x4D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Approximate reciprocal: only the 2^-14
        # relative-error bound is architectural, the
        # estimate bits are processor-defined. This
        # model truncates the exact reciprocal to 16
        # mantissa fraction bits; the finite cases
        # below are that model's values (several,
        # e.g. 3.0 and 1.5, match native exactly,
        # and every case is within 2^-16 relative
        # error of the exact reciprocal, checked
        # here), while the special cases match
        # native execution exactly. The upper half
        # of dest is copied from src1 unchanged
        # (merge semantics, verified natively with
        # the destination preset to all ones and a
        # garbage upper half in src2).
        cases = [
            (0x3FF0000000000000, 0x3FF0000000000000),
            (0x4000000000000000, 0x3FE0000000000000),
            (0x4008000000000000, 0x3FD5555000000000),
            (0x4010000000000000, 0x3FD0000000000000),
            (0x3FE0000000000000, 0x4000000000000000),
            (0x3FF8000000000000, 0x3FE5555000000000),
            (0x3FB999999999999A, 0x4024000000000000),
            (0x4024000000000000, 0x3FB9999000000000),
            (0x4059000000000000, 0x3F847AE000000000),
            (0x400921FB54442D18, 0x3FD45F3000000000),
            (0x401C000000000000, 0x3FC2492000000000),
            (0x4022000000000000, 0x3FBC71C000000000),
            (0x4026000000000000, 0x3FB745D000000000),
            (0xC008000000000000, 0xBFD5555000000000),
            # specials, exact native results
            (0x0000000000000000, 0x7FF0000000000000),
            (0x8000000000000000, 0xFFF0000000000000),
            (0x7FF0000000000000, 0x0000000000000000),
            (0xFFF0000000000000, 0x8000000000000000),
            (0x7FF8000000000001, 0x7FF8000000000001),
            (0x7FF0000000000001, 0x7FF8000000000001),
            (0xFFF4000000000000, 0xFFFC000000000000),
            (0x0000000000000001, 0x7FF0000000000000),
            (0x8000000000000001, 0xFFF0000000000000),
            (0x000FFFFFFFFFFFFF, 0x7FD0000000000000),
            (0x0010000000000000, 0x7FD0000000000000),
            (0x7FEFFFFFFFFFFFFF, 0x0004000000000000),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src_bits, want in cases:
                    m = run(mod, BASE,
                            {2: pack2(0x0123456789ABCDEF, MERGE_HI),
                             3: pack2(src_bits, 0xDEADBEEFCAFEBABE),
                             1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack2(want, MERGE_HI))
                    src = struct.unpack(
                        "<d", struct.pack("<Q", src_bits))[0]
                    out = struct.unpack(
                        "<d", struct.pack("<Q", want))[0]
                    if src and abs(src) != float("inf")                             and src == src                             and abs(out) != float("inf") and out:
                        self.assertLessEqual(
                            abs(out * src - 1.0), 2.0 ** -14)
                src_bits, want = cases[2]
                m = run(mod, HIGH,
                        {10: pack2(0x0123456789ABCDEF, MERGE_HI),
                         11: pack2(src_bits, 0xDEADBEEFCAFEBABE)})
                self.assertEqual(m.xmm[9], pack2(want, MERGE_HI))
                # dest aliasing src1: upper half is the
                # old dest upper half, read first
                m = run(mod, ALIAS1,
                        {1: pack2(0x0123456789ABCDEF, MERGE_HI),
                         3: pack2(src_bits, 0xDEADBEEFCAFEBABE)})
                self.assertEqual(m.xmm[1], pack2(want, MERGE_HI))
                # dest aliasing src2
                m = run(mod, ALIAS2,
                        {2: pack2(0x0123456789ABCDEF, MERGE_HI),
                         1: pack2(src_bits, 0xDEADBEEFCAFEBABE)})
                self.assertEqual(m.xmm[1], pack2(want, MERGE_HI))
                # src1 == src2: merge upper half comes
                # from that same register
                m = run(mod, SRC12,
                        {3: pack2(src_bits, MERGE_HI)})
                self.assertEqual(m.xmm[1], pack2(want, MERGE_HI))
                # writemask bit 0 only: dest preset
                # 100.0, src1 low 7.0, src2 2.0
                for kval, merging_lo in ((1, 0x3FE0000000000000),
                                         (3, 0x3FE0000000000000),
                                         (0xFF, 0x3FE0000000000000),
                                         (0x8001, 0x3FE0000000000000),
                                         (0, 0x4059000000000000),
                                         (2, 0x4059000000000000),
                                         (0xFE, 0x4059000000000000),
                                         (0x8000, 0x4059000000000000)):
                    regs = {1: pack2(0x4059000000000000, 0xAAAAAAAAAAAAAAAA),
                            2: pack2(0x401C000000000000, MERGE_HI),
                            3: pack2(0x4000000000000000, 0xDEADBEEFCAFEBABE)}
                    m = run(mod, BASE, regs, k={2: kval})
                    self.assertEqual(m.xmm[1], pack2(merging_lo, MERGE_HI))
                    m = run(mod, ZEROING, regs, k={2: kval})
                    zeroing_lo = merging_lo if kval & 1 else 0
                    self.assertEqual(m.xmm[1], pack2(zeroing_lo, MERGE_HI))
                # masked off specials are not written
                for src_bits in (0, 0x7FF0000000000001):
                    regs = {1: pack2(0x4059000000000000, 0xAAAAAAAAAAAAAAAA),
                            2: pack2(0x401C000000000000, MERGE_HI),
                            3: pack2(src_bits, 0)}
                    m = run(mod, BASE, regs, k={2: 0})
                    self.assertEqual(m.xmm[1], pack2(0x4059000000000000, MERGE_HI))
                    m = run(mod, ZEROING, regs, k={2: 0})
                    self.assertEqual(m.xmm[1], pack2(0, MERGE_HI))


if __name__ == "__main__":
    unittest.main()
