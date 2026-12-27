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


# vpmovmskb eax, xmm3 (2-byte VEX, assembler form)
CASE = [0xC5, 0xF9, 0xD7, 0xC3]
# sign bits at bytes 0,3,6,9,12,15
SRC = sum((0x80 if i % 3 == 0 else 0x7F) << (8 * i) for i in range(16))
MASK = 0x9249


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vpmovmskb", ("r", 0), ("x", 3),
                                  None, 4, 4))
                # vpmovmskb rax, xmm3 (3-byte VEX, W=1)
                row = dec(mod, [0xC4, 0xE1, 0xF9, 0xD7, 0xC3])
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 0), ("x", 3), 8, 5))
                # vpmovmskb eax, xmm3 (3-byte VEX, W=0)
                row = dec(mod, [0xC4, 0xE1, 0x79, 0xD7, 0xC3])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 0), ("x", 3), 4))
                # vpmovmskb r9d, xmm11
                row = dec(mod, [0xC4, 0x41, 0x79, 0xD7, 0xCB])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 11), 4))
                # vpmovmskb r9, xmm3
                row = dec(mod, [0xC4, 0x61, 0xF9, 0xD7, 0xCB])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 3), 8))
                # vpmovmskb r9d, xmm3 (2-byte VEX, R inverted)
                row = dec(mod, [0xC5, 0x79, 0xD7, 0xCB])
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 9), ("x", 3), 4, 4))
                # L=1 ymm form, pp none/F3/F2, m-mmmm
                # 0F38/0F3A, VEX.vvvv not 1111 (native
                # #UD), memory source (mod != 3), legacy
                # 66/F3 prefix or REX before VEX, and the
                # nonexistent EVEX form are rejected.
                for raw in ([0xC5, 0xFD, 0xD7, 0xC3],
                            [0xC4, 0xE1, 0x7D, 0xD7, 0xC3],
                            [0xC5, 0xF8, 0xD7, 0xC3],
                            [0xC5, 0xFA, 0xD7, 0xC3],
                            [0xC5, 0xFB, 0xD7, 0xC3],
                            [0xC4, 0xE2, 0x79, 0xD7, 0xC3],
                            [0xC4, 0xE3, 0x79, 0xD7, 0xC3],
                            [0xC5, 0xE9, 0xD7, 0xC3],
                            [0xC4, 0xE1, 0x69, 0xD7, 0xC3],
                            [0xC5, 0xF9, 0xD7, 0x03],
                            [0xC4, 0xE1, 0x79, 0xD7, 0x43, 0x10],
                            [0x66, 0xC5, 0xF9, 0xD7, 0xC3],
                            [0xF3, 0xC5, 0xF9, 0xD7, 0xC3],
                            [0x48, 0xC5, 0xF9, 0xD7, 0xC3],
                            [0x62, 0xF1, 0x7D, 0x08, 0xD7, 0xC3]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="r32"):
                # Native vector: sign bits at bytes
                # 0,3,6,9,12,15 give mask 0x9249; dest
                # prefilled all-ones zero-extends.
                m = run(mod, CASE, {3: SRC}, {0: (1 << 64) - 1})
                self.assertEqual(m.regs[0], MASK)
                self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__, op="r64-w1"):
                m = run(mod, [0xC4, 0xE1, 0xF9, 0xD7, 0xC3],
                        {3: SRC}, {0: (1 << 64) - 1})
                self.assertEqual(m.regs[0], MASK)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x79, 0xD7, 0xCB],
                        {11: SRC}, {9: (1 << 64) - 1})
                self.assertEqual(m.regs[9], MASK)
                self.assertEqual(m.xmm[11], SRC)
            with self.subTest(mod=mod.__name__, op="all-ones"):
                m = run(mod, CASE, {3: (1 << 128) - 1})
                self.assertEqual(m.regs[0], 0xFFFF)
            with self.subTest(mod=mod.__name__, op="all-zero"):
                m = run(mod, CASE, {3: 0}, {0: (1 << 64) - 1})
                self.assertEqual(m.regs[0], 0)


if __name__ == "__main__":
    unittest.main()
