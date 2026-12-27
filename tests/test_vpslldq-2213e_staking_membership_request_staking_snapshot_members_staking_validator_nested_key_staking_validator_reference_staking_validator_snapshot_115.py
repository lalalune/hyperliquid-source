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


# vpslldq xmm3, xmm1, 3 (2-byte VEX)
CASE = [0xC5, 0xE1, 0x73, 0xF9, 0x03]


def pack8(values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))


# Native vectors: source bytes 0..15 shifted left by
# 3 bytes; a0..af shifted left by 15 bytes leaves a0
# in the top byte; counts 16 and 255 zero the dest.
SRC = pack8(range(16))
EXPECT3 = pack8([0, 0, 0] + list(range(13)))
SRC_HI = pack8(range(0xA0, 0xB0))
EXPECT15 = pack8([0] * 15 + [0xA0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpslldq", ("x", 3), ("x", 1), 3, 5))
                # 3-byte VEX form, same operands
                row = dec(mod, [0xC4, 0xE1, 0x61, 0x73, 0xF9, 0x03])
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 3), ("x", 1), 3, 6))
                # VEX.R ignored by the CPU (native)
                row = dec(mod, [0xC5, 0x61, 0x73, 0xF9, 0x03])
                self.assertEqual((row.a, row.b), (("x", 3), ("x", 1)))
                # vpslldq xmm11, xmm9, 15
                row = dec(mod, [0xC4, 0xC1, 0x21, 0x73, 0xF9, 0x0F])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 15))
                # Memory source (mod != 3, #UD natively),
                # W=1, L=1, pp none/F2/F3, m-mmmm 0F38/0F3A/
                # none, opcode 72/71, ModRM reg /3 vpsrldq,
                # /2, /6, /0, legacy pslldq, legacy prefix
                # or REX before VEX, EVEX
                for raw in ([0xC5, 0xE1, 0x73, 0x78, 0x10, 0x01],
                            [0xC5, 0xE1, 0x73, 0x78, 0xF0, 0x01],
                            [0xC4, 0xE1, 0x61, 0x73, 0x78, 0x10, 0x01],
                            [0xC4, 0xE1, 0xE1, 0x73, 0xF9, 0x03],
                            [0xC5, 0xE5, 0x73, 0xF9, 0x03],
                            [0xC4, 0xE1, 0x65, 0x73, 0xF9, 0x03],
                            [0xC5, 0xE0, 0x73, 0xF9, 0x03],
                            [0xC5, 0xE2, 0x73, 0xF9, 0x03],
                            [0xC5, 0xE3, 0x73, 0xF9, 0x03],
                            [0xC4, 0xE2, 0x61, 0x73, 0xF9, 0x03],
                            [0xC4, 0xE3, 0x61, 0x73, 0xF9, 0x03],
                            [0xC4, 0xE0, 0x61, 0x73, 0xF9, 0x03],
                            [0xC5, 0xE1, 0x72, 0xF9, 0x03],
                            [0xC5, 0xE1, 0x71, 0xF9, 0x03],
                            [0xC5, 0xE1, 0x73, 0xD9, 0x03],
                            [0xC5, 0xE1, 0x73, 0xD1, 0x03],
                            [0xC5, 0xE1, 0x73, 0xF1, 0x03],
                            [0xC5, 0xE1, 0x73, 0xC1, 0x03],
                            [0x66, 0x0F, 0x73, 0xF9, 0x03],
                            [0x66, 0xC5, 0xE1, 0x73, 0xF9, 0x03],
                            [0x48, 0xC5, 0xE1, 0x73, 0xF9, 0x03],
                            [0x62, 0xF1, 0x65, 0x08, 0x73, 0xF9, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="count3"):
                m = run(mod, CASE, {1: SRC, 3: (1 << 128) - 1})
                self.assertEqual(m.xmm[3], EXPECT3)
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="count0"):
                m = run(mod, [0xC5, 0xE1, 0x73, 0xF9, 0x00], {1: SRC})
                self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__, op="count1"):
                m = run(mod, [0xC5, 0xE1, 0x73, 0xF9, 0x01], {1: SRC_HI})
                self.assertEqual(m.xmm[3],
                                 pack8([0] + list(range(0xA0, 0xAF))))
            with self.subTest(mod=mod.__name__, op="high-count15"):
                m = run(mod, [0xC4, 0xC1, 0x21, 0x73, 0xF9, 0x0F],
                        {9: SRC_HI})
                self.assertEqual(m.xmm[11], EXPECT15)
            for count in (16, 17, 255):
                with self.subTest(mod=mod.__name__, op="zero", count=count):
                    m = run(mod, [0xC5, 0xE1, 0x73, 0xF9, count],
                            {1: SRC, 3: (1 << 128) - 1})
                    self.assertEqual(m.xmm[3], 0)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpslldq xmm1, xmm1, 3
                m = run(mod, [0xC5, 0xF1, 0x73, 0xF9, 0x03], {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT3)


if __name__ == "__main__":
    unittest.main()
