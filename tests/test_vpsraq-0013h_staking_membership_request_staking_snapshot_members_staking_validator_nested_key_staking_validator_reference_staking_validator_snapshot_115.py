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


# vpsraq xmm1, xmm2, xmm3 / xmm11, xmm10, xmm9 (high registers)
REG = [0x62, 0xF1, 0xED, 0x08, 0xE2, 0xCB]
HIGH = [0x62, 0x51, 0xAD, 0x08, 0xE2, 0xD9]
# vpsraq xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16) / [rcx+r8]
MEM = [0x62, 0xF1, 0xED, 0x08, 0xE2, 0x09]
MEM16 = [0x62, 0xF1, 0xED, 0x08, 0xE2, 0x49, 0x01]
SIB = [0x62, 0xB1, 0xED, 0x08, 0xE2, 0x0C, 0x01]

# Native source: low qword negative, high qword positive
SRC = (0x7FFFFFFFFFFFFFFF << 64) | 0x8000000000000000
ALL_ONES = (1 << 128) - 1


def shifted(count):
    shift = count if count < 63 else 63
    low = (-(1 << 63)) >> shift
    high = 0x7FFFFFFFFFFFFFFF >> shift
    return (high << 64) | (low & 0xFFFFFFFFFFFFFFFF)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG)
                self.assertEqual(
                    (row.op, row.a, row.b, row.cc, row.size, row.width),
                    ("vpsraq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, unsupported), L'L=11,
                # pp none/F3/F2, m-mmmm 0F38/0F3A/none,
                # EVEX.W=0 (VPSRAD), EVEX.V'=0 (source
                # xmm16+, unsupported), z with aaa=0,
                # writemask aaa=1 (unsupported), EVEX.b
                # (register and memory count), EVEX.R'=0
                # (dest xmm16+), EVEX.X=0 with mod=3
                # (count xmm16+), other opcode, legacy
                # prefix or REX before EVEX, VEX form
                for raw in ([0x62, 0xF1, 0xED, 0x28, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x68, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x00, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x88, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x09, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x18, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x18, 0xE2, 0x09],
                            [0x62, 0xE1, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xB1, 0xED, 0x08, 0xE2, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x00, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x08, 0xE2, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x08, 0xE2, 0xCB],
                            [0xC4, 0xE1, 0x6D, 0xE2, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for count in (0, 1, 4, 63, 64, 100,
                              0xFFFFFFFFFFFFFFFF):
                    # upper qword of count operand is ignored
                    m = run(mod, REG,
                            {1: ALL_ONES, 2: SRC,
                             3: (0xDEADBEEFCAFE << 64) | count})
                    self.assertEqual(m.xmm[1], shifted(count))
                    self.assertEqual(m.xmm[2], SRC)
                # count >= 64 saturates to the sign of each lane
                m = run(mod, REG, {2: SRC, 3: 64})
                self.assertEqual(m.xmm[1], 0xFFFFFFFFFFFFFFFF)
                m = run(mod, HIGH, {10: SRC, 9: 4})
                self.assertEqual(m.xmm[11], shifted(4))
                # memory count, upper qword ignored
                m = run(mod, MEM, {2: SRC}, {1: 0x1000},
                        {0x1000: (999 << 64) | 4})
                self.assertEqual(m.xmm[1], shifted(4))
                m = run(mod, MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: 63, 0x1010: 1})
                self.assertEqual(m.xmm[1], shifted(1))
                # dest aliases source and count: vpsraq xmm1, xmm1, xmm1
                m = run(mod, [0x62, 0xF1, 0xF5, 0x08, 0xE2, 0xC9],
                        {1: (0x8000000000000000 << 64) | 4})
                self.assertEqual(
                    m.xmm[1],
                    (0xF800000000000000 << 64) | 0)


if __name__ == "__main__":
    unittest.main()
