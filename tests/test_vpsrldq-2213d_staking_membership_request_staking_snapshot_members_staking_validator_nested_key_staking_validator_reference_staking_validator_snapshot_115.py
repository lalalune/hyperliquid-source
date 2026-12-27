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


# vpsrldq xmm3, xmm2, 4 (canonical 2-byte VEX)
CASE = [0xC5, 0xE1, 0x73, 0xDA, 0x04]

# Native vectors: source bytes 0..15 (byte i at bits 8*i).
SRC = int.from_bytes(bytes(range(16)), "little")


def shifted(count):
    if count >= 16:
        return 0
    return int.from_bytes(bytes(range(count, 16))
                          + bytes(count), "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpsrldq", ("x", 3), ("x", 2), 4, 5))
                # 3-byte VEX form, W=0 and W=1 (WIG, native)
                for raw in ([0xC4, 0xE1, 0x61, 0x73, 0xDA, 0x04],
                            [0xC4, 0xE1, 0xE1, 0x73, 0xDA, 0x04]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.size),
                                     ("vpsrldq", ("x", 3), ("x", 2), 4, 6))
                # VEX.R / VEX.X ignored (native): reg field is
                # the /3 opcode extension
                for raw in ([0xC5, 0x61, 0x73, 0xDA, 0x04],
                            [0xC4, 0x61, 0x61, 0x73, 0xDA, 0x04],
                            [0xC4, 0xA1, 0x61, 0x73, 0xDA, 0x04]):
                    row = dec(mod, raw)
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 3), ("x", 2), 4))
                # vpsrldq xmm11, xmm9, 16 (high dest and source)
                row = dec(mod, [0xC4, 0xC1, 0x21, 0x73, 0xD9, 0x10])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 11), ("x", 9), 16, 6))
                # imm8 carried whole, incl. counts above 16
                row = dec(mod, [0xC5, 0xE1, 0x73, 0xDA, 0xFF])
                self.assertEqual(row.cc, 255)
                # Memory r/m (#UD natively, no m128 form),
                # L=1, pp none/F2/F3, m-mmmm 0F38/0F3A/none,
                # reg field /2 vpsrlq, /6 vpsllq, /7 vpslldq
                # and other fields, other opcodes, legacy
                # prefix or REX before VEX, EVEX
                for raw in ([0xC5, 0xE1, 0x73, 0x58, 0x10, 0x04],
                            [0xC4, 0xE1, 0x61, 0x73, 0x58, 0x10, 0x04],
                            [0xC5, 0xE1, 0x73, 0x1D, 0, 0, 0, 0, 0x04],
                            [0xC5, 0xE5, 0x73, 0xDA, 0x04],
                            [0xC4, 0xE1, 0x65, 0x73, 0xDA, 0x04],
                            [0xC5, 0xE0, 0x73, 0xDA, 0x04],
                            [0xC5, 0xE2, 0x73, 0xDA, 0x04],
                            [0xC5, 0xE3, 0x73, 0xDA, 0x04],
                            [0xC4, 0xE2, 0x61, 0x73, 0xDA, 0x04],
                            [0xC4, 0xE3, 0x61, 0x73, 0xDA, 0x04],
                            [0xC4, 0xE0, 0x61, 0x73, 0xDA, 0x04],
                            [0xC5, 0xE1, 0x73, 0xD2, 0x04],
                            [0xC5, 0xE1, 0x73, 0xF2, 0x04],
                            [0xC5, 0xE1, 0x73, 0xFA, 0x04],
                            [0xC5, 0xE1, 0x73, 0xC2, 0x04],
                            [0xC5, 0xE1, 0x73, 0xCA, 0x04],
                            [0xC5, 0xE1, 0x73, 0xE2, 0x04],
                            [0xC5, 0xE1, 0x73, 0xEA, 0x04],
                            [0xC5, 0xE1, 0x72, 0xDA, 0x04],
                            [0xC5, 0xE1, 0x71, 0xDA, 0x04],
                            [0x66, 0xC5, 0xE1, 0x73, 0xDA, 0x04],
                            [0xF3, 0xC5, 0xE1, 0x73, 0xDA, 0x04],
                            [0x48, 0xC5, 0xE1, 0x73, 0xDA, 0x04],
                            [0x62, 0xF1, 0x65, 0x08, 0x73, 0xDA, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for count in (0, 1, 4, 15, 16, 17, 255):
                with self.subTest(mod=mod.__name__, count=count):
                    m = run(mod, [0xC5, 0xE1, 0x73, 0xDA, count],
                            {2: SRC, 3: (1 << 128) - 1})
                    self.assertEqual(m.xmm[3], shifted(count))
                    self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xE1, 0x73, 0xDA, 0x04],
                        {2: SRC})
                self.assertEqual(m.xmm[3], shifted(4))
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0xC1, 0x21, 0x73, 0xD9, 0x04],
                        {9: SRC})
                self.assertEqual(m.xmm[11], shifted(4))
                m = run(mod, [0xC4, 0xC1, 0x21, 0x73, 0xD9, 0x10],
                        {9: SRC, 11: (1 << 128) - 1})
                self.assertEqual(m.xmm[11], 0)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpsrldq xmm2, xmm2, 4
                m = run(mod, [0xC5, 0xE9, 0x73, 0xDA, 0x04], {2: SRC})
                self.assertEqual(m.xmm[2], shifted(4))


if __name__ == "__main__":
    unittest.main()
