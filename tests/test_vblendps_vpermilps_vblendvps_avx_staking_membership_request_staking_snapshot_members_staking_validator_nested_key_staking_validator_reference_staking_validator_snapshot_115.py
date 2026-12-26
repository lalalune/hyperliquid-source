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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


class AvxBlendPermuteTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vblendps": [0xC4, 0xE3, 0x71, 0x0C, 0xC2, 0x0A],
                 "vblendpd": [0xC4, 0xE3, 0x71, 0x0D, 0xC2, 0x02],
                 "vpblendd": [0xC4, 0xE3, 0x71, 0x02, 0xC2, 0x05],
                 "vpermilps": [0xC4, 0xE3, 0x79, 0x04, 0xC2, 0x1B],
                 "vpermilpd": [0xC4, 0xE3, 0x79, 0x05, 0xC2, 0x01],
                 "vblendvps": [0xC4, 0xE2, 0x71, 0x4A, 0xDA],
                 "vblendvpd": [0xC4, 0xE2, 0x71, 0x4B, 0xDA],
                 "vpblendvb": [0xC4, 0xE2, 0x71, 0x4C, 0xDA]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src1 = 4 << 96 | 3 << 64 | 2 << 32 | 1
                src2 = 40 << 96 | 30 << 64 | 20 << 32 | 10
                # vblendps xmm0, xmm1, xmm2, 0b1010
                m = run(mod, [0xC4, 0xE3, 0x71, 0x0C, 0xC2, 0x0A],
                        {1: src1, 2: src2})
                self.assertEqual(m.xmm[0],
                                 40 << 96 | 3 << 64 | 20 << 32 | 1)
                # vpblendd imm 0b0101
                m.step(dec(mod, [0xC4, 0xE3, 0x71, 0x02, 0xC2, 0x05]))
                self.assertEqual(m.xmm[0],
                                 4 << 96 | 30 << 64 | 2 << 32 | 10)
                # vblendpd imm 0b10: high qword from src2
                m.xmm[1] = 2 << 64 | 1
                m.xmm[2] = 20 << 64 | 10
                m.step(dec(mod, [0xC4, 0xE3, 0x71, 0x0D, 0xC2, 0x02]))
                self.assertEqual(m.xmm[0], 20 << 64 | 1)
                # vpermilps xmm0, xmm2, imm fields 3,2,1,0 -> 0x1B
                m.xmm[2] = src1
                m.step(dec(mod, [0xC4, 0xE3, 0x79, 0x04, 0xC2, 0x1B]))
                self.assertEqual(m.xmm[0],
                                 1 << 96 | 2 << 64 | 3 << 32 | 4)
                # vpermilpd imm 0b01: swap qwords
                m.xmm[2] = 2 << 64 | 1
                m.step(dec(mod, [0xC4, 0xE3, 0x79, 0x05, 0xC2, 0x01]))
                self.assertEqual(m.xmm[0], 1 << 64 | 2)
                # variable blends: dest xmm3, mask xmm0
                m.xmm[1] = src1
                m.xmm[2] = src2
                m.xmm[0] = 1 << 127 | 1 << 63
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x4A, 0xDA]))
                self.assertEqual(m.xmm[3],
                                 40 << 96 | 3 << 64 | 20 << 32 | 1)
                m.xmm[0] = 1 << 63
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x4B, 0xDA]))
                self.assertEqual(m.xmm[3],
                                 4 << 96 | 3 << 64 | 20 << 32 | 10)
                m.xmm[1] = 0x0102030405060708
                m.xmm[2] = 0x1112131415161718
                m.xmm[0] = 0x8000800080008000
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x4C, 0xDA]))
                self.assertEqual(m.xmm[3], 0x1102130415061708)

if __name__ == "__main__":
    unittest.main()
