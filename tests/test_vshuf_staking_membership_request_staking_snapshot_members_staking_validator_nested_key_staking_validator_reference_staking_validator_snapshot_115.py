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


# Two-byte VEX: vshufps xmm0, xmm1, xmm2, 0x1b / vshufpd xmm0, xmm1, xmm2, 2.
CASES = {'vshufps': [197, 240, 198, 194, 27],
         'vshufpd': [197, 241, 198, 194, 2]}
# Three-byte VEX extended: xmm8, xmm9, xmm10.
EXT = {'vshufps': [196, 65, 48, 198, 194, 228],
       'vshufpd': [196, 65, 49, 198, 194, 1]}
# Memory SRC2 forms: xmm0, xmm1, [rax], imm8.
MEM = {'vshufps': [197, 240, 198, 0, 27],
       'vshufpd': [197, 241, 198, 0, 2]}


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (32 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.cc, 1)
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.target, raw[-1])
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.cc, row.b),
                                     (op, ("x", 8), 9, ("x", 10)))
                    self.assertEqual(row.target, EXT[op][-1])
                    row = dec(mod, MEM[op])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.b[0], "m")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # L=1 (256-bit) form is not modelled: #UD here.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 244, 198, 194, 27])

    def test_execute(self):
        src1 = pack32([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        src2 = pack32([0x55555555, 0x66666666, 0x77777777, 0x88888888])
        # imm8 0x1b: dwords src1[3], src1[2], src2[1], src2[0].
        # imm8 2: qwords src1[0], src2[1].
        expected = {
            "vshufps": pack32([0x44444444, 0x33333333,
                               0x66666666, 0x55555555]),
            "vshufpd": (src1 & ((1 << 64) - 1)) | (src2 & ~((1 << 64) - 1)),
        }
        # Extended forms: imm8 0xe4 -> src1[0], src1[1], src2[2], src2[3];
        # imm8 1 -> src1 qword1, src2 qword0.
        expected_ext = {
            "vshufps": pack32([0x11111111, 0x22222222,
                               0x77777777, 0x88888888]),
            "vshufpd": (src1 >> 64) | ((src2 & ((1 << 64) - 1)) << 64),
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    m = run(mod, raw, {0: (1 << 128) - 1, 1: src1, 2: src2})
                    self.assertEqual(m.xmm[0], expected[op], op)
                    # SRC1 (xmm1) and SRC2 (xmm2) are unchanged.
                    self.assertEqual(m.xmm[1], src1, op + " src1 kept")
                    self.assertEqual(m.xmm[2], src2, op + " src2 kept")
                    m = run(mod, MEM[op], {0: (1 << 128) - 1, 1: src1},
                            {0: 0x1000}, {0x1000: src2})
                    self.assertEqual(m.xmm[0], expected[op], op + " mem")
                    m = run(mod, EXT[op], {9: src1, 10: src2})
                    self.assertEqual(m.xmm[8], expected_ext[op], op + " ext")

if __name__ == "__main__":
    unittest.main()
