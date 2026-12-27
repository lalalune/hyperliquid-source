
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


# vpabsq xmm1, xmm3 (objdump-verified, W=1)
CASE = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCB]
HIGH = [0x62, 0x52, 0xFD, 0x08, 0x1F, 0xDC]
# mem128, disp8 scaled by 16: [rcx], [rcx+16], [rcx-16], SIB
MEM = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x09]
MEM16 = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x49, 0x01]
MEM_M16 = [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0x49, 0xFF]
SIB = [0x62, 0xB2, 0xFD, 0x08, 0x1F, 0x0C, 0x01]
# Native: qwords -5, INT64_MIN -> 5, INT64_MIN
SRC = 0x8000000000000000FFFFFFFFFFFFFFFB
EXPECT = 0x80000000000000000000000000000005
MEMSRC = 0x0000000000000009FFFFFFFFFFFFFFF9
MEMEXPECT = 0x00000000000000090000000000000007


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpabsq", ("x", 1), ("x", 3), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpabsq", ("x", 11), ("x", 12), None))
                self.assertEqual(dec(mod, MEM).b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 1, None, 1, 16, False), 7))
                self.assertEqual(dec(mod, MEM_M16).b, ("m", 1, None, 1, -16, False))
                self.assertEqual(dec(mod, SIB).b, ("m", 1, 8, 1, 0, False))
                # W=0, vvvv!=1111, V'=0, L'L 01/10/11, EVEX.b
                # reg/mem, z aaa=0, aaa=1, z+aaa=1, R'=0,
                # X=0 mod=3, pp none/F2/F3, m-mmmm 0F/0F3A,
                # opcodes 1C/1D/1E, legacy/REX, VEX form
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x00, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x28, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x48, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x68, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x18, 0x1F, 0x09],
                            [0x62, 0xF2, 0xFD, 0x88, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x09, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x89, 0x1F, 0xCB],
                            [0x62, 0xE2, 0xFD, 0x08, 0x1F, 0xCB],
                            [0x62, 0xB2, 0xFD, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x1F, 0xCB],
                            [0x62, 0xF3, 0xFD, 0x08, 0x1F, 0xCB, 0x00],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1C, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1D, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x08, 0x1E, 0xCB],
                            [0x66, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCB],
                            [0x48, 0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xCB],
                            [0xC4, 0xE2, 0xF9, 0x1F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 3: SRC})
                self.assertEqual((m.xmm[1], m.xmm[3]), (EXPECT, SRC))
                self.assertEqual(run(mod, HIGH, {11: 0, 12: SRC}).xmm[11], EXPECT)
                m = run(mod, MEM16, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: MEMSRC})
                self.assertEqual(m.xmm[1], MEMEXPECT)
                m = run(mod, SIB, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: MEMSRC})
                self.assertEqual(m.xmm[1], MEMEXPECT)
                m = run(mod, [0x62, 0xF2, 0xFD, 0x08, 0x1F, 0xDB], {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
