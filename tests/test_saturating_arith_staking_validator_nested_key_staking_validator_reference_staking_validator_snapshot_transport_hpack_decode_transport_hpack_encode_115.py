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
OPS = [(0xEC, "paddsb"), (0xED, "paddsw"), (0xE8, "psubsb"),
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


class SaturatingTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for opcode, op in OPS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, opcode, size, left, right, expected):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, opcode=opcode):
                m = run(mod, [0x66, 0x0F, opcode, 0xC1],
                        {0: pack(left, size), 1: pack(right, size)})
                self.assertEqual(m.xmm[0], pack(expected, size))

    def test_signed_byte(self):
        left = [127, -128, 100, -100, 10, -10, 0, 127] + [0] * 8
        right = [1, -1, 100, -100, -20, 20, 5, -128] + [0] * 8
        self.check(0xEC, 1, left, right,
                   [127, -128, 127, -128, -10, 10, 5, -1] + [0] * 8)
        self.check(0xE8, 1, left, right,
                   [126, -127, 0, 0, 30, -30, -5, 127] + [0] * 8)

    def test_signed_word(self):
        left = [32767, -32768, 30000, -30000, 10, -10, 0, 32767]
        right = [1, -1, 10000, -10000, -20, 20, 5, -32768]
        self.check(0xED, 2, left, right,
                   [32767, -32768, 32767, -32768, -10, 10, 5, -1])
        self.check(0xE9, 2, left, right,
                   [32766, -32767, 20000, -20000, 30, -30, -5, 32767])

    def test_unsigned(self):
        left = [255, 0, 200, 10, 0, 255, 100, 50] + [0] * 8
        right = [1, 1, 100, 20, 0, 255, 50, 50] + [0] * 8
        self.check(0xDC, 1, left, right,
                   [255, 1, 255, 30, 0, 255, 150, 100] + [0] * 8)
        self.check(0xD8, 1, left, right,
                   [254, 0, 100, 0, 0, 0, 50, 0] + [0] * 8)
        leftw = [65535, 0, 60000, 10, 0, 65535, 1000, 50]
        rightw = [1, 1, 10000, 20, 0, 65535, 500, 50]
        self.check(0xDD, 2, leftw, rightw,
                   [65535, 1, 65535, 30, 0, 65535, 1500, 100])
        self.check(0xD9, 2, leftw, rightw,
                   [65534, 0, 50000, 0, 0, 0, 500, 0])


if __name__ == "__main__":
    unittest.main()
