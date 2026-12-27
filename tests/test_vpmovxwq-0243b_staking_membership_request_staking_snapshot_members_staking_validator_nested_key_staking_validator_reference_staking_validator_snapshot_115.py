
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


# {evex} vpmovsxwq/vpmovzxwq xmm1, xmm3 (objdump-verified)
CASE_SX = [0x62, 0xF2, 0x7D, 0x08, 0x24, 0xCB]
CASE_ZX = [0x62, 0xF2, 0x7D, 0x08, 0x34, 0xCB]
# EVEX.W=1 ignored for both (native, identical result)
CASE_SX_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x24, 0xCB]
CASE_ZX_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x34, 0xCB]
HIGH_SX = [0x62, 0x52, 0x7D, 0x08, 0x24, 0xDC]
HIGH_ZX = [0x62, 0x52, 0x7D, 0x08, 0x34, 0xDC]
# mem32, disp8 scaled by 4: [rcx], [rcx+4], [rcx-4], zx [rcx+8]
MEM_SX = [0x62, 0xF2, 0x7D, 0x08, 0x24, 0x09]
MEM_SX4 = [0x62, 0xF2, 0x7D, 0x08, 0x24, 0x49, 0x01]
MEM_SX_M4 = [0x62, 0xF2, 0x7D, 0x08, 0x24, 0x49, 0xFF]
MEM_ZX8 = [0x62, 0xF2, 0x7D, 0x08, 0x34, 0x49, 0x02]
SIB_ZX = [0x62, 0xB2, 0x7D, 0x08, 0x34, 0x0C, 0x01]
# Native: low words 7fff 8000, garbage above 4 bytes read
SRC = 0x1122334455667788FFFF000180007FFF
EXPECT_SX = 0xFFFFFFFFFFFF80000000000000007FFF
EXPECT_ZX = 0x00000000000080000000000000007FFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_SX)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovsxwq", ("x", 1), ("x", 3), None, 6, 4))
                row = dec(mod, CASE_ZX)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vpmovzxwq", ("x", 1), ("x", 3), None, 4))
                for raw, op in ((CASE_SX_W1, "vpmovsxwq"), (CASE_ZX_W1, "vpmovzxwq"),
                                (HIGH_SX, "vpmovsxwq"), (HIGH_ZX, "vpmovzxwq")):
                    row = dec(mod, raw)
                    dest = ("x", 11) if raw[1] == 0x52 else ("x", 1)
                    src = ("x", 12) if raw[1] == 0x52 else ("x", 3)
                    self.assertEqual((row.op, row.a, row.b, row.cc), (op, dest, src, None))
                self.assertEqual(dec(mod, MEM_SX).b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM_SX4)
                self.assertEqual((row.b, row.size), (("m", 1, None, 1, 4, False), 7))
                self.assertEqual(dec(mod, MEM_SX_M4).b, ("m", 1, None, 1, -4, False))
                row = dec(mod, MEM_ZX8)
                self.assertEqual((row.op, row.b), ("vpmovzxwq", ("m", 1, None, 1, 8, False)))
                self.assertEqual(dec(mod, SIB_ZX).b, ("m", 1, 8, 1, 0, False))
                # vvvv!=1111, V'=0, L'L 01/10/11, EVEX.b reg/mem,
                # z aaa=0, aaa=1, z+aaa=1, R'=0, X=0 mod=3,
                # pp none/F3/F2, m-mmmm 0F/0F3A, opcodes
                # 23/25/33/35, legacy/REX before EVEX, VEX forms
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x48, 0x34, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x24, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x34, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x09, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x89, 0x34, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x24, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x34, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x34, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x24, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x24, 0xCB, 0x00],
                            [0x62, 0xF2, 0x7D, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x25, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x35, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x24, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x24, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x24, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x34, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE_SX, {1: 0, 3: SRC})
                self.assertEqual((m.xmm[1], m.xmm[3]), (EXPECT_SX, SRC))
                m = run(mod, CASE_ZX, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_ZX)
                self.assertEqual(run(mod, CASE_SX_W1, {1: 0, 3: SRC}).xmm[1], EXPECT_SX)
                self.assertEqual(run(mod, CASE_ZX_W1, {1: 0, 3: SRC}).xmm[1], EXPECT_ZX)
                self.assertEqual(run(mod, HIGH_SX, {11: 0, 12: SRC}).xmm[11], EXPECT_SX)
                self.assertEqual(run(mod, HIGH_ZX, {11: 0, 12: SRC}).xmm[11], EXPECT_ZX)
                # mem32 at [rcx+4] disp8=1 scaled by 4 (native form)
                m = run(mod, MEM_SX4, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1004: 0xA5A5A5A5A5A5A5A5A5A5A5A580007FFF})
                self.assertEqual(m.xmm[1], EXPECT_SX)
                m = run(mod, MEM_ZX8, {1: 0}, {1: 0x1000},
                        {0x1008: 0xA5A5A5A5A5A5A5A5A5A5A5A580007FFF})
                self.assertEqual(m.xmm[1], EXPECT_ZX)
                m = run(mod, SIB_ZX, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: 0xA5A5A5A5A5A5A5A5A5A5A5A580007FFF})
                self.assertEqual(m.xmm[1], EXPECT_ZX)
                # alias dest=source
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x24, 0xDB], {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT_SX)


if __name__ == "__main__":
    unittest.main()
