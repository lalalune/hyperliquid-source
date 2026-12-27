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


# vpermilpd xmm3, xmm2, 1 / vpermilpd xmm3, xmm2, xmm1
CASE = [0xC4, 0xE3, 0x79, 0x05, 0xDA, 0x01]
REG = [0xC4, 0xE2, 0x69, 0x0D, 0xD9]
A = 0xAAAAAAAAAAAAAAAA
B = 0xBBBBBBBBBBBBBBBB
SRC = (B << 64) | A
SENTINEL = (0xBEEFBEEFBEEFBEEF << 64) | 0xDEADDEADDEADDEAD


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.size,
                                  row.width, row.target, row.cc),
                                 ("vpermilpd", ("x", 3), ("x", 2), 6, 16, 1, None))
                row = dec(mod, REG)
                self.assertEqual((row.op, row.a, row.b, row.size,
                                  row.width, row.target, row.cc),
                                 ("vpermilpd", ("x", 3), ("x", 1), 5, 16, 2, 1))
                # High registers, both forms
                row = dec(mod, [0xC4, 0x43, 0x79, 0x05, 0xD9, 0x03])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 11), ("x", 9), 3))
                row = dec(mod, [0xC4, 0x42, 0x29, 0x0D, 0xD9])
                self.assertEqual((row.a, row.b, row.target),
                                 (("x", 11), ("x", 9), 10))
                # Memory source/control, disp8 unscaled
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x05, 0x58, 0x10, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.size, row.width),
                                 ("m", 16, 7, 16))
                row = dec(mod, [0xC4, 0xE2, 0x69, 0x0D, 0x58, 0xF0])
                self.assertEqual((row.b[0], row.b[4], row.size), ("m", -16, 6))
                # L=1 ymm (out of scope), pp none/F3, W=1 (#UD),
                # imm vvvv != 1111 (#UD), wrong m-mmmm, other
                # opcode, legacy prefix/REX before VEX (#UD), EVEX
                for raw in ([0xC4, 0xE3, 0x7D, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE2, 0x6D, 0x0D, 0xD9],
                            [0xC4, 0xE3, 0x78, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x7A, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE2, 0x68, 0x0D, 0xD9],
                            [0xC4, 0xE3, 0xF9, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE2, 0xE9, 0x0D, 0xD9],
                            [0xC4, 0xE3, 0x71, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE2, 0x79, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x69, 0x0D, 0xD9],
                            [0xC4, 0xE1, 0x79, 0x05, 0xDA, 0x01],
                            [0xC4, 0xE3, 0x79, 0x06, 0xDA, 0x01],
                            [0x66, 0xC4, 0xE3, 0x79, 0x05, 0xDA, 0x01],
                            [0x48, 0xC4, 0xE3, 0x79, 0x05, 0xDA, 0x01],
                            [0x62, 0xF3, 0x7D, 0x08, 0x05, 0xDA, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native imm vectors, src hi=B lo=A
            for imm, expect in ((0, (A << 64) | A), (1, (A << 64) | B),
                                (2, (B << 64) | A), (3, (B << 64) | B),
                                (0xFF, (B << 64) | B), (0x04, (A << 64) | A)):
                with self.subTest(mod=mod.__name__, imm=imm):
                    raw = CASE[:-1] + [imm]
                    m = run(mod, raw, {2: SRC, 3: SENTINEL})
                    self.assertEqual(m.xmm[3], expect)
                    self.assertEqual(m.xmm[2], SRC)
            # Native register-control vectors: bit1 per qword only
            for ctl, expect in (((2 << 64) | 0, (B << 64) | A),
                                ((0 << 64) | 3, (A << 64) | B),
                                ((1 << 64) | 2, (A << 64) | B),
                                ((0xFFFFFFFFFFFFFFFF << 64)
                                 | 0xFFFFFFFFFFFFFFFD, (B << 64) | A)):
                with self.subTest(mod=mod.__name__, ctl=hex(ctl)):
                    m = run(mod, REG, {1: ctl, 2: SRC, 3: SENTINEL})
                    self.assertEqual(m.xmm[3], expect)
            with self.subTest(mod=mod.__name__, op="mem-imm"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x05, 0x58, 0x10, 0x01],
                        {3: SENTINEL}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[3], (A << 64) | B)
            with self.subTest(mod=mod.__name__, op="mem-reg"):
                m = run(mod, [0xC4, 0xE2, 0x69, 0x0D, 0x58, 0x10],
                        {2: SRC, 3: SENTINEL}, {0: 0x1000},
                        {0x1010: (2 << 64) | 0})
                self.assertEqual(m.xmm[3], (B << 64) | A)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x43, 0x79, 0x05, 0xD9, 0x03],
                        {9: SRC, 11: SENTINEL})
                self.assertEqual(m.xmm[11], (B << 64) | B)
                m = run(mod, [0xC4, 0x42, 0x29, 0x0D, 0xD9],
                        {9: (0 << 64) | 3, 10: SRC, 11: SENTINEL})
                self.assertEqual(m.xmm[11], (A << 64) | B)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermilpd xmm2, xmm2, 1
                m = run(mod, [0xC4, 0xE3, 0x79, 0x05, 0xD2, 0x01], {2: SRC})
                self.assertEqual(m.xmm[2], (A << 64) | B)
                # vpermilpd xmm2, xmm2, xmm1 (dest = first source)
                m = run(mod, [0xC4, 0xE2, 0x69, 0x0D, 0xD1],
                        {1: (0 << 64) | 3, 2: SRC})
                self.assertEqual(m.xmm[2], (A << 64) | B)
                # vpermilpd xmm1, xmm2, xmm1 (dest = control)
                m = run(mod, [0xC4, 0xE2, 0x69, 0x0D, 0xC9],
                        {1: (0 << 64) | 3, 2: SRC})
                self.assertEqual(m.xmm[1], (A << 64) | B)


if __name__ == "__main__":
    unittest.main()
