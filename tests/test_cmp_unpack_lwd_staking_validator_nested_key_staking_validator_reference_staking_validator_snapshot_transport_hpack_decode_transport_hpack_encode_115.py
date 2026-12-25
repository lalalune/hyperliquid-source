import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

MODS = (staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115,)
SKIP = {'transport_hpack_decode_115': ['punpcklwd'], 'transport_hpack_encode_115': ['punpcklwd']}


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class CmpUnpackTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for opcode, op in [(0x61, "punpcklwd"), (0x75, "pcmpeqw"),
                               (0x64, "pcmpgtb"), (0x65, "pcmpgtw"),
                               (0x66, "pcmpgtd")]:
                if op in SKIP.get(mod.__name__, ()): continue
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def test_punpcklwd(self):
        a = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        b = pack([101, 102, 103, 104, 105, 106, 107, 108], 2)
        expected = pack([1, 101, 2, 102, 3, 103, 4, 104], 2)
        for mod in MODS:
            if "punpcklwd" in SKIP.get(mod.__name__, ()): continue
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x61, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], expected)

    def test_pcmpeqw(self):
        a = pack([1, 2, 3, 4, 5, 6, 7, 8], 2)
        b = pack([1, 9, 3, 9, 5, 9, 7, 9], 2)
        expected = pack([0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0, 0xFFFF, 0], 2)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x75, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], expected)

    def test_pcmpgt_signed(self):
        cases = [
            (0x64, 1, [1, -1, 127, -128, 0, 5, -5, 10, 0, 0, 0, 0, 0, 0, 0, 0],
             [0, -2, 126, 127, 0, 6, -6, 10, 0, 0, 0, 0, 0, 0, 0, 0]),
            (0x65, 2, [1, -1, 32767, -32768, 0, 5, -5, 10],
             [0, -2, 32766, 32767, 0, 6, -6, 10]),
            (0x66, 4, [1, -1, 2147483647, -2147483648],
             [0, -2, 2147483646, 2147483647]),
        ]
        for opcode, size, left, right in cases:
            mask = (1 << (8 * size)) - 1
            expected = pack([mask if l > r else 0
                             for l, r in zip(left, right)], size)
            for mod in MODS:
                with self.subTest(mod=mod.__name__, opcode=opcode):
                    m = run(mod, [0x66, 0x0F, opcode, 0xC1],
                            {0: pack(left, size), 1: pack(right, size)})
                    self.assertEqual(m.xmm[0], expected)


if __name__ == "__main__":
    unittest.main()
