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


# dest xmm1, VEX.vvvv xmm2, r/m xmm3
CASES = {'vsm4rnds4': [0xC4, 0xE2, 0x6B, 0xDA, 0xCB],
         'vsm4key4': [0xC4, 0xE2, 0x6A, 0xDA, 0xCB]}

# GB/T 32907 example: key = plaintext =
# 0123456789abcdeffedcba9876543210.  Dword lane 0 is
# the first word.  SRC1/SRC2/dest packs below are the
# state words, first four round keys, and X4..X7 for
# vsm4rnds4; and K0..K3 (key words xor FK), CK0..CK3,
# and rk0..rk3 for vsm4key4.
STATE = 0x76543210FEDCBA9889ABCDEF01234567
RK = 0x7BA920775A6AB19A41662B61F12186F9
RNDS_OUT = 0xCC13E2EE11C1E22AA18B4CB227FAD345
KWORDS = 0xC42410CC99A12B0FDF01FEBFA292FFA1
CK = 0x545B6269383F464D1C232A3100070E15


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 5)
                    bad = [list(raw) for _ in range(6)]
                    bad[0][2] |= 0x04  # L=1, 256-bit ymm form
                    bad[1][2] |= 0x80  # W=1
                    bad[2][2] &= ~3    # pp=NP
                    bad[2][2] |= 1     # pp=66
                    bad[3][1] = 0xE1   # mm=0F, not 0F38
                    bad[4][3] = 0xDB   # wrong opcode
                    bad[5][2] &= ~3    # pp=NP
                    for raw_bad in bad:
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw_bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/vvvv/r/m: xmm9, xmm10, xmm11.
                row = dec(mod, [0xC4, 0x42, 0x2A, 0xDA, 0xCB])
                self.assertEqual(row.op, "vsm4key4")
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                # Memory r/m operand.
                row = dec(mod, [0xC4, 0xE2, 0x6B, 0xDA, 0x08])
                self.assertEqual(row.op, "vsm4rnds4")
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vsm4rnds4"],
                        {1: 0, 2: STATE, 3: RK})
                self.assertEqual(m.xmm[1], RNDS_OUT)
                m = run(mod, CASES["vsm4key4"],
                        {1: 0, 2: KWORDS, 3: CK})
                self.assertEqual(m.xmm[1], RK)
                # Memory round keys ([rax]).
                m = run(mod, [0xC4, 0xE2, 0x6B, 0xDA, 0x08],
                        {1: 0, 2: STATE}, {0: 0x1000},
                        {0x1000: RK})
                self.assertEqual(m.xmm[1], RNDS_OUT)
                # Zero state and zero round keys: every
                # mixed word is sbox[0]=0xd6 in each byte
                # for the first word, chained after.
                m = run(mod, CASES["vsm4rnds4"],
                        {1: 0, 2: 0, 3: 0})
                self.assertNotEqual(m.xmm[1], 0)
                # Dest may alias SRC1 (vvvv) register.
                m = run(mod, [0xC4, 0xE2, 0x73, 0xDA, 0xCB],
                        {1: STATE, 3: RK})
                self.assertEqual(m.xmm[1], RNDS_OUT)

if __name__ == "__main__":
    unittest.main()
