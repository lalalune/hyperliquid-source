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
SKIP = {}
OPS = [(0xFC, "paddb"), (0xFD, "paddw"), (0xFE, "paddd"),
       (0xF8, "psubb"), (0xF9, "psubw"), (0xFA, "psubd"),
       (0xEC, "paddsb"), (0xED, "paddsw"), (0xE8, "psubsb"),
       (0xE9, "psubsw"), (0xDC, "paddusb"), (0xDD, "paddusw"),
       (0xD8, "psubusb"), (0xD9, "psubusw")]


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


class PaddPsubTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for opcode, op in OPS:
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, opcode, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, [0x66, 0x0F, opcode, 0xC1],
                        {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_wrapping_byte_word_dword(self):
        left_b = pack([250, 1, 128, 0] + [10] * 12, 1)
        right_b = pack([10, 255, 128, 1] + [20] * 12, 1)
        self.check(0xFC, "paddb", left_b, right_b,
                   pack([4, 0, 0, 1] + [30] * 12, 1))
        self.check(0xF8, "psubb", left_b, right_b,
                   pack([240, 2, 0, 255] + [246] * 12, 1))
        left_w = pack([65535, 32768, 5, 0, 100, 200, 300, 400], 2)
        right_w = pack([1, 32768, 7, 1, 100, 300, 100, 500], 2)
        self.check(0xFD, "paddw", left_w, right_w,
                   pack([0, 0, 12, 1, 200, 500, 400, 900], 2))
        self.check(0xF9, "psubw", left_w, right_w,
                   pack([65534, 0, 65534, 65535, 0, 65436, 200, 65436], 2))
        left_d = pack([0xFFFFFFFF, 5, 0x80000000, 7], 4)
        right_d = pack([1, 7, 0x80000000, 7], 4)
        self.check(0xFE, "paddd", left_d, right_d,
                   pack([0, 12, 0, 14], 4))
        self.check(0xFA, "psubd", left_d, right_d,
                   pack([0xFFFFFFFE, 0xFFFFFFFE, 0, 0], 4))

    def test_signed_saturating(self):
        left_b = pack([100, -100, 127, -128, 50, -50] + [0] * 10, 1)
        right_b = pack([100, -100, 1, -1, -60, 60] + [1] * 10, 1)
        self.check(0xEC, "paddsb", left_b, right_b,
                   pack([127, -128, 127, -128, -10, 10] + [1] * 10, 1))
        self.check(0xE8, "psubsb", left_b, right_b,
                   pack([0, 0, 126, -127, 110, -110] + [255] * 10, 1))
        left_w = pack([30000, -30000, 32767, -32768, 100, -100, 0, 5], 2)
        right_w = pack([30000, -30000, 1, -1, -200, 200, 0, -5], 2)
        self.check(0xED, "paddsw", left_w, right_w,
                   pack([32767, -32768, 32767, -32768,
                         -100, 100, 0, 0], 2))
        self.check(0xE9, "psubsw", left_w, right_w,
                   pack([0, 0, 32766, -32767, 300, -300, 0, 10], 2))

    def test_unsigned_saturating(self):
        left_b = pack([200, 10, 255, 0, 100, 100] + [5] * 10, 1)
        right_b = pack([100, 20, 1, 1, 100, 101] + [9] * 10, 1)
        self.check(0xDC, "paddusb", left_b, right_b,
                   pack([255, 30, 255, 1, 200, 201] + [14] * 10, 1))
        self.check(0xD8, "psubusb", left_b, right_b,
                   pack([100, 0, 254, 0, 0, 0] + [0] * 10, 1))
        left_w = pack([60000, 10, 65535, 0, 1000, 1000, 7, 8], 2)
        right_w = pack([10000, 20, 1, 1, 1000, 1001, 9, 8], 2)
        self.check(0xDD, "paddusw", left_w, right_w,
                   pack([65535, 30, 65535, 1, 2000, 2001, 16, 16], 2))
        self.check(0xD9, "psubusw", left_w, right_w,
                   pack([50000, 0, 65534, 0, 0, 0, 0, 0], 2))


if __name__ == "__main__":
    unittest.main()
