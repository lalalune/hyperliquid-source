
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


# vsqrtpd xmm1, xmm2 (canonical 2-byte VEX)
CASE = [0xC5, 0xF9, 0x51, 0xCA]
# lanes 4.0, 9.0 -> 2.0, 3.0
SRC = 0x4010000000000000 | (0x4022000000000000 << 64)
EXPECT = 0x4000000000000000 | (0x4008000000000000 << 64)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vsqrtpd", ("x", 1), ("x", 2),
                                  None, 16, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x79, 0x51, 0xCA],
                            [0xC4, 0xE1, 0xF9, 0x51, 0xCA]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.width, row.size),
                                     ("vsqrtpd", ("x", 1), ("x", 2),
                                      None, 16, 5))
                # vsqrtpd xmm9, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x79, 0x51, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vsqrtpd xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF9, 0x51, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vsqrtpd", ("x", 1), "m", 16, None, 5))
                # vsqrtpd xmm1, [rax-16]
                row = dec(mod, [0xC5, 0xF9, 0x51, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none/F3/F2 (C5 and C4),
                # m-mmmm 0F38/0F3A/none, VEX.vvvv not 1111
                # (native #UD), legacy 66/F3 prefix or REX
                # before VEX, and the separate EVEX form
                # are rejected.
                for raw in ([0xC5, 0xFD, 0x51, 0xCA],
                            [0xC4, 0xE1, 0x7D, 0x51, 0xCA],
                            [0xC5, 0xF8, 0x51, 0xCA],
                            [0xC5, 0xFA, 0x51, 0xCA],
                            [0xC5, 0xFB, 0x51, 0xCA],
                            [0xC4, 0xE1, 0x78, 0x51, 0xCA],
                            [0xC4, 0xE1, 0x7A, 0x51, 0xCA],
                            [0xC4, 0xE1, 0x7B, 0x51, 0xCA],
                            [0xC4, 0xE2, 0x79, 0x51, 0xCA],
                            [0xC4, 0xE3, 0x79, 0x51, 0xCA],
                            [0xC4, 0xE0, 0x79, 0x51, 0xCA],
                            [0xC5, 0xE9, 0x51, 0xCA],
                            [0xC4, 0xE1, 0x69, 0x51, 0xCA],
                            [0x66, 0xC5, 0xF9, 0x51, 0xCA],
                            [0xF3, 0xC5, 0xF9, 0x51, 0xCA],
                            [0x48, 0xC5, 0xF9, 0x51, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x51, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: sqrt(4.0)=2.0,
                # sqrt(9.0)=3.0; source unchanged.
                m = run(mod, CASE, {2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x51, 0xCA],
                        {2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x79, 0x51, 0xCB],
                        {11: SRC})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xF9, 0x51, 0x48, 0x10],
                        {}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xF9, 0x51, 0x48, 0xF0],
                        {}, {0: 0x1000}, {0x0FF0: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vsqrtpd xmm2, xmm2
                m = run(mod, [0xC5, 0xF9, 0x51, 0xD2], {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="neg-negzero"):
                # sqrt(-4.0) is the indefinite QNaN,
                # sqrt(-0.0) is -0.0 (native).
                src = 0xC010000000000000 | (0x8000000000000000 << 64)
                m = run(mod, CASE, {2: src})
                self.assertEqual(m.xmm[1], 0xFFF8000000000000
                                 | (0x8000000000000000 << 64))
            with self.subTest(mod=mod.__name__, op="nan"):
                # sNaN quieted with payload kept, negative
                # qNaN unchanged (native).
                src = 0x7FF0000000000001 | (0xFFF8000000000001 << 64)
                m = run(mod, CASE, {2: src})
                self.assertEqual(m.xmm[1], 0x7FF8000000000001
                                 | (0xFFF8000000000001 << 64))
            with self.subTest(mod=mod.__name__, op="sqrt2-inf"):
                src = 0x4000000000000000 | (0x7FF0000000000000 << 64)
                m = run(mod, CASE, {2: src})
                self.assertEqual(m.xmm[1], 0x3FF6A09E667F3BCD
                                 | (0x7FF0000000000000 << 64))
            with self.subTest(mod=mod.__name__, op="neginf-zero"):
                src = 0xFFF0000000000000
                m = run(mod, CASE, {2: src})
                self.assertEqual(m.xmm[1], 0xFFF8000000000000)


if __name__ == "__main__":
    unittest.main()
