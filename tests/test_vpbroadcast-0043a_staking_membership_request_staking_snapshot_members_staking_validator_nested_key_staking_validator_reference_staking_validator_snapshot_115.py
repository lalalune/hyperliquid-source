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


# vpbroadcastw/d xmm1, eax and vpbroadcastq xmm1, rax
BCW = [0x62, 0xF2, 0x7D, 0x08, 0x7B, 0xC8]
BCD = [0x62, 0xF2, 0x7D, 0x08, 0x7C, 0xC8]
BCQ = [0x62, 0xF2, 0xFD, 0x08, 0x7C, 0xC8]
# vpbroadcastw xmm10, r8d (high dest and source registers)
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x7B, 0xD0]
# EVEX.X = 0 is ignored for a GP source (native-verified)
X0 = [0x62, 0xB2, 0x7D, 0x08, 0x7B, 0xC8]

SRC = 0x1122334455667788


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, op in ((BCW, "vpbroadcastw"),
                                (BCD, "vpbroadcastd"),
                                (BCQ, "vpbroadcastq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b,
                                      row.size, row.width),
                                     (op, ("x", 1), ("r", 0), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 10), ("r", 8)))
                row = dec(mod, X0)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpbroadcastw", ("x", 1), ("r", 0)))
                # writemask, mask+z, ymm/zmm, dest xmm16+
                # and xmm/memory-source and VEX forms
                # (valid but unsupported); z with aaa=0,
                # EVEX.b, pp none/F3/F2, m-mmmm
                # 0F/0F3A/00, EVEX.W=1 with 7B,
                # EVEX.vvvv != 1111, EVEX.V'=0, L'L=11,
                # mod != 3, opcode 7A (vpbroadcastb),
                # legacy prefix or REX before EVEX
                # (native #UD except m-mmmm=0F and 7A,
                # different instructions)
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x89, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x28, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x48, 0x7C, 0xC8],
                            [0x62, 0xE2, 0x7D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x08, 0x79, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x58, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x59, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x79, 0x09],
                            [0xC4, 0xE2, 0x79, 0x79, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x18, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7C, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7C, 0x08, 0x7C, 0xC8],
                            [0x62, 0xF1, 0x7D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF3, 0x7D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF0, 0x7D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0xFD, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x75, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x00, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x68, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x7D, 0x08, 0x7B, 0x08],
                            [0x62, 0xF2, 0x7D, 0x08, 0x7B, 0x48, 0x00],
                            [0x62, 0xF2, 0xFD, 0x08, 0x7C, 0x08],
                            [0x62, 0xF2, 0x7D, 0x08, 0x7A, 0xC8],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x7B, 0xC8],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x7B, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, BCW, {1: (1 << 128) - 1}, {0: SRC})
                self.assertEqual(m.xmm[1], 0x7788 * ((1 << 128) - 1) // 0xFFFF)
                m = run(mod, BCD, {}, {0: SRC})
                self.assertEqual(m.xmm[1],
                                 0x55667788 | 0x55667788 << 32 |
                                 0x55667788 << 64 | 0x55667788 << 96)
                m = run(mod, BCQ, {}, {0: SRC})
                self.assertEqual(m.xmm[1], SRC | SRC << 64)
                m = run(mod, HIGH, {}, {8: 0xDEADBEEF1234})
                self.assertEqual(m.xmm[10], 0x1234 * ((1 << 128) - 1) // 0xFFFF)
                m = run(mod, X0, {}, {0: SRC})
                self.assertEqual(m.xmm[1], 0x7788 * ((1 << 128) - 1) // 0xFFFF)


if __name__ == "__main__":
    unittest.main()
