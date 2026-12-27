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


# vpermi2w xmm1, xmm2, xmm3 (EVEX.128): dest xmm1 holds the
# indices, xmm2 is table1 (EVEX.vvvv), xmm3 is table2
CASE = [0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB]
# vpermi2w xmm11, xmm10, xmm9 (high registers)
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x75, 0xD9]
# vpermi2w xmm1, xmm2, [rcx] and [rcx+16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x75, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x75, 0x49, 0x01]
# dest aliasing table1 (xmm1, xmm1, xmm3) and table2
# (xmm1, xmm2, xmm1)
ALIAS1 = [0x62, 0xF2, 0xF5, 0x08, 0x75, 0xCB]
ALIAS2 = [0x62, 0xF2, 0xED, 0x08, 0x75, 0xC9]

# Native vectors: indices [0,1,7,8,9,15,3,12] over tables
# [100..107] and [200..207]
def pack(words):
    return sum(w << (16 * i) for i, w in enumerate(words))


IDX = pack([0, 1, 7, 8, 9, 15, 3, 12])
TABLE1 = pack([100, 101, 102, 103, 104, 105, 106, 107])
TABLE2 = pack([200, 201, 202, 203, 204, 205, 206, 207])
EXPECT = pack([100, 101, 107, 200, 201, 207, 103, 204])
# index high bits are ignored (low 4 bits select)
IDX_HI = pack([0x10, 0xFFF9, 0x20, 0xFF08,
               0x800F, 0x1234, 0x0007, 0xFFF0])
EXPECT_HI = pack([100, 201, 100, 200, 207, 104, 107, 100])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpermi2w", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                # L'L=01/10, pp none/F3/F2, W=0 (dword form),
                # m-mmmm 0F/0F3A, EVEX.V'=0, z with aaa=0,
                # writemask aaa=1 (unsupported), EVEX.b with a
                # register or memory table2 (no word
                # broadcast), EVEX.R'=0 (dest xmm16+), other
                # opcode, legacy prefix or REX before EVEX,
                # and the VEX form
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x75, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x75, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x75, 0x09],
                            [0x62, 0xE2, 0xED, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x74, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB],
                            [0xC4, 0xE2, 0xED, 0x75, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="tables"):
                m = run(mod, CASE, {1: IDX, 2: TABLE1, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], TABLE1)
                self.assertEqual(m.xmm[3], TABLE2)
                m = run(mod, CASE, {1: IDX_HI, 2: TABLE1, 3: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT_HI)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM, {1: IDX, 2: TABLE1},
                        {1: 0x1000}, {0x1000: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM16, {1: IDX, 2: TABLE1},
                        {1: 0x1000}, {0x1010: TABLE2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {11: IDX, 10: TABLE1, 9: TABLE2})
                self.assertEqual(m.xmm[11], EXPECT)
                # dest aliases table1: table1 is the indices
                m = run(mod, ALIAS1, {1: IDX, 3: TABLE2})
                self.assertEqual(m.xmm[1],
                                 pack([0, 1, 12, 200, 201, 207, 8, 204]))
                # dest aliases table2: table2 is the indices
                m = run(mod, ALIAS2, {1: IDX, 2: TABLE1})
                self.assertEqual(m.xmm[1],
                                 pack([100, 101, 107, 0, 1, 12, 103, 9]))


if __name__ == "__main__":
    unittest.main()
