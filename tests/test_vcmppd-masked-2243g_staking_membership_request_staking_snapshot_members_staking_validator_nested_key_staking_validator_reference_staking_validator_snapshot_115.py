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


# vcmppd k1{k2}, xmm2, xmm3, imm8
def base(pred=1):
    return [0x62, 0xF1, 0xED, 0x0A, 0xC2, 0xCB, pred]


HIGH = [0x62, 0xD1, 0xAD, 0x0E, 0xC2, 0xFB, 0x1F]  # k7{k6}, xmm10, xmm11, 31
MEM = [0x62, 0xF1, 0xED, 0x0A, 0xC2, 0x08, 0x03]  # k1{k2}, xmm2, [rax], 3
MEM16 = [0x62, 0xF1, 0xED, 0x0A, 0xC2, 0x48, 0x01, 0x04]  # [rax+16], 4
SIB = [0x62, 0xB1, 0xED, 0x0B, 0xC2, 0x0C, 0x01, 0x05]  # {k3} [rcx+r8], 5
ALIAS_K = [0x62, 0xF1, 0xED, 0x0A, 0xC2, 0xD3, 0x0F]  # k2{k2}, xmm2, xmm3, 15


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


# Native predicate results (mask 0x3, dest preset all ones):
# case A src1=[1.0, 2.0] src2=[1.0, 1.0];
# case B src1=[1.0, QNaN] src2=[2.0, 1.0].
WANT_A = [1, 0, 1, 0, 2, 3, 2, 3, 1, 0, 1, 0, 2, 3, 2, 3,
          1, 0, 1, 0, 2, 3, 2, 3, 1, 0, 1, 0, 2, 3, 2, 3]
WANT_B = [0, 1, 1, 2, 3, 2, 2, 1, 2, 3, 3, 0, 1, 0, 0, 3,
          0, 1, 1, 2, 3, 2, 2, 1, 2, 3, 3, 0, 1, 0, 0, 3]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcmppd", ("k", 1), ("x", 3),
                                  2 | 1 << 5 | 2 << 12, 7, 16))
                # imm8 upper 3 bits ignored: 0xE1 is predicate 1
                row = dec(mod, base(0xE1))
                self.assertEqual(row.cc, 2 | 1 << 5 | 2 << 12)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11),
                                  10 | 31 << 5 | 6 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False),
                                  2 | 3 << 5 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 | 4 << 5 | 2 << 12, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False),
                                  2 | 5 << 5 | 3 << 12))
                # unmasked, z=1 (with/without mask), EVEX.b
                # (register and broadcast mem), L'L, V'=0,
                # pp 66/F3/F2/none at W=0/W=1 (vcmpps and
                # vcmpsd are separate variants), U=0,
                # m-mmmm 00/0F38/0F3A, EVEX.R/R' extension
                # of the k destination, src2 xmm19,
                # reserved P0 bit, legacy prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x8A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x88, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x1A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x1A, 0xC2, 0x08, 0x00],
                            [0x62, 0xF1, 0xED, 0x2A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x4A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x6A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xED, 0x02, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF1, 0xE9, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF0, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF2, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF3, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0x71, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xE1, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xB1, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x62, 0xF5, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0xC2, 0xCB, 0x00],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0xC2, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        s_a = pack_bits([0x3FF0000000000000, 0x4000000000000000])
        t_a = pack_bits([0x3FF0000000000000, 0x3FF0000000000000])
        s_b = pack_bits([0x3FF0000000000000, 0x7FF8000000000000])
        t_b = pack_bits([0x4000000000000000, 0x3FF0000000000000])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # All 32 predicates against native vectors;
                # dest k1 preset 0xFF by run(), so exact
                # equality also proves upper dest bits and
                # masked-off lanes are zeroed. Mask bits
                # above lane 1 are ignored.
                for pred in range(32):
                    for s1, s2, want in ((s_a, t_a, WANT_A[pred]),
                                         (s_b, t_b, WANT_B[pred])):
                        for mask in (0, 1, 2, 3, 4, 5, 0xFFFF):
                            m = run(mod, base(pred), {2: s1, 3: s2},
                                    k={2: mask})
                            self.assertEqual(m.k[1], want & mask & 3,
                                             (pred, mask))
                # imm8 upper bits ignored natively (32 == EQ,
                # 255 == TRUE_US)
                m = run(mod, base(32), {2: s_a, 3: t_a}, k={2: 3})
                self.assertEqual(m.k[1], WANT_A[0])
                m = run(mod, base(255), {2: s_a, 3: t_a}, k={2: 3})
                self.assertEqual(m.k[1], 3)
                # high registers, predicate 31 TRUE
                m = run(mod, HIGH, {10: s_a, 11: t_a}, k={6: 1})
                self.assertEqual(m.k[7], 1)
                m = run(mod, HIGH, {10: s_a, 11: t_a}, k={6: 3})
                self.assertEqual(m.k[7], 3)
                # mem128 second source, predicate 3 UNORD
                m = run(mod, MEM, {2: s_b}, regs={0: 0x1000},
                        mem={0x1000: t_b}, k={2: 3})
                self.assertEqual(m.k[1], WANT_B[3])
                # destination is the writemask register:
                # mask read before the write (native)
                for mask in (0, 1, 2, 3):
                    m = run(mod, ALIAS_K, {2: s_a, 3: t_a}, k={2: mask})
                    self.assertEqual(m.k[2], mask)
                # SNaN / -0.0 vs 1.0 / +0.0 (native):
                # EQ lane1 only (-0 == +0), UNORD lane0,
                # NEQ_UQ lane0, NEQ_OQ none, TRUE both.
                s_c = pack_bits([0x7FF4000000000000, 0x8000000000000000])
                t_c = pack_bits([0x3FF0000000000000, 0])
                for pred, want in ((0, 2), (3, 1), (4, 1), (12, 0),
                                   (15, 3), (7, 2), (8, 3)):
                    m = run(mod, base(pred), {2: s_c, 3: t_c}, k={2: 3})
                    self.assertEqual(m.k[1], want, pred)
                # inf / -inf both orders (native):
                # LT lane0, GT lane1, EQ none, ORD both.
                s_d = pack_bits([0xFFF0000000000000, 0x7FF0000000000000])
                t_d = pack_bits([0x7FF0000000000000, 0xFFF0000000000000])
                for pred, want in ((0, 0), (1, 1), (14, 2), (7, 3),
                                   (2, 1), (13, 2)):
                    m = run(mod, base(pred), {2: s_d, 3: t_d}, k={2: 3})
                    self.assertEqual(m.k[1], want, pred)


if __name__ == "__main__":
    unittest.main()
