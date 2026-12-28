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


# vfixupimmpd xmm1, xmm2, xmm3, imm8 (xmm2 = table)
def base(imm):
    return [0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x08, 0x54, 0xCB, 0x12]  # xmm9, xmm10, xmm11, 0x12
MEM = [0x62, 0xF3, 0xED, 0x08, 0x54, 0x08, 0x34]  # xmm1, xmm2, [rax], 0x34
MEM16 = [0x62, 0xF3, 0xED, 0x08, 0x54, 0x48, 0x01, 0x34]  # [rax+16]
SIB = [0x62, 0xB3, 0xED, 0x08, 0x54, 0x0C, 0x01, 0x34]  # [rcx+r8]
ALIAS = [0x62, 0xF3, 0xED, 0x08, 0x54, 0xC9, 0]  # dest = source2
TABALIAS = [0x62, 0xF3, 0xF5, 0x08, 0x54, 0xCB, 0]  # dest = table

S1 = 0x405BC00000000000  # 111.0
# lane0 table bytes a8 f5 79 1b: QNaN tok8, SNaN tok10,
# zero tok5, unused f, -inf tok9, +inf tok7, -finite
# tok11, +finite tok1; lane1 table all tok0 (source1)
TABLE = 0x1B79F5A8


def lanes(lo, hi):
    return lo | (hi << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0xAB))
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.target,
                     row.size, row.width),
                    ("vfixupimmpd", ("x", 1), ("x", 3), 0xAB, 2, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 9), ("x", 11), 0x12, 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 8))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # writemask, z, EVEX.b, L'L != 00, V'=0,
                # pp none/F3/F2, W=0, m-mmmm 00/0F/0F38,
                # opcode 55/53, dest/source2 xmm17,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x09, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x18, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x28, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x48, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x68, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x00, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEC, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x55, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x08, 0x53, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source1 111.0 both lanes,
        # table above, lane1 source2 +finite (tok0)
        cases = [(0x7FF8000000000001, 0),                   # QNaN -> +0
                 (0xFFF8000000000001, 0),                   # -QNaN -> +0
                 (0x7FF0000000000001, 0x3FF0000000000000),  # SNaN -> +1
                 (0, 0x7FF0000000000000),                   # +0 -> +inf
                 (0x8000000000000000, 0x7FF0000000000000),  # -0 -> +inf
                 (0xFFF0000000000000, 0xBFF0000000000000),  # -inf -> -1
                 (0x7FF0000000000000, 0x8000000000000000),  # +inf -> -0
                 (0xC000000000000000, 0x3FE0000000000000),  # -2 -> 0.5
                 (0x8000000000000001, 0x3FE0000000000000),  # -den -> 0.5
                 (0x4000000000000000, 0x4000000000000000),  # +2 -> source2
                 (1, 1)]                                    # +den -> source2
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src2, want in cases:
                    for imm in (0, 0xFF):
                        m = run(mod, base(imm),
                                {1: lanes(S1, S1), 2: TABLE,
                                 3: lanes(src2, 0x4000000000000000)})
                        self.assertEqual(m.xmm[1], lanes(want, S1),
                                         (hex(src2), imm))
                # every token, source2 -finite and QNaN
                tokens = [S1, 0xC000000000000000, 0xFFF8000000000000,
                          0xFFF8000000000000, 0xFFF0000000000000,
                          0x7FF0000000000000, 0xFFF0000000000000,
                          0x8000000000000000, 0, 0xBFF0000000000000,
                          0x3FF0000000000000, 0x3FE0000000000000,
                          0x4056800000000000, 0x3FF921FB54442D18,
                          0x7FEFFFFFFFFFFFFF, 0xFFEFFFFFFFFFFFFF]
                for token, want in enumerate(tokens):
                    tab = token * 0x11111111
                    m = run(mod, base(0),
                            {1: lanes(S1, S1), 2: lanes(tab, tab),
                             3: lanes(0xC000000000000000,
                                      0xC000000000000000)})
                    self.assertEqual(m.xmm[1], lanes(want, want), token)
                # token 2 quiets SNaN, payload preserved
                m = run(mod, base(0),
                        {1: lanes(S1, S1), 2: lanes(0x22222222, 0),
                         3: lanes(0x7FF0000000000001, 0)})
                self.assertEqual(m.xmm[1],
                                 lanes(0x7FF8000000000001, S1))
                m = run(mod, HIGH,
                        {9: lanes(S1, S1), 10: TABLE,
                         11: lanes(0, 0x4000000000000000)})
                self.assertEqual(m.xmm[9],
                                 lanes(0x7FF0000000000000, S1))
                m = run(mod, MEM, {1: lanes(S1, S1), 2: TABLE},
                        {0: 0x1000},
                        {0x1000: lanes(0xFFF0000000000000,
                                       0x4000000000000000)})
                self.assertEqual(m.xmm[1],
                                 lanes(0xBFF0000000000000, S1))
                m = run(mod, MEM16, {1: lanes(S1, S1), 2: TABLE},
                        {0: 0x1000},
                        {0x1000: lanes(9, 9),
                         0x1010: lanes(0x4000000000000000,
                                       0x4000000000000000)})
                self.assertEqual(m.xmm[1],
                                 lanes(0x4000000000000000, S1))
                m = run(mod, ALIAS,
                        {1: lanes(0x7FF8000000000001,
                                  0x4000000000000000), 2: TABLE})
                self.assertEqual(m.xmm[1], lanes(0, 0x4000000000000000))
                m = run(mod, TABALIAS,
                        {1: TABLE, 3: lanes(0, 0x4000000000000000)})
                self.assertEqual(m.xmm[1],
                                 lanes(0x7FF0000000000000, 0))


if __name__ == "__main__":
    unittest.main()
