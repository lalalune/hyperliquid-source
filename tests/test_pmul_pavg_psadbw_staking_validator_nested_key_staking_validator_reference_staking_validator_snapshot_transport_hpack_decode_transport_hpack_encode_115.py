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
OPS = [(0xE5, "pmulhw"), (0xD5, "pmullw"), (0xE4, "pmulhuw"),
       (0xE0, "pavgb"), (0xE3, "pavgw"), (0xF6, "psadbw")]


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


class PmulPavgPsadbwTests(unittest.TestCase):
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

    def test_packed_multiply_word(self):
        left = pack([3, -2, 32767, -32768, 0xFFFF, 0x8000, 256, -1], 2)
        right = pack([4, 5, 2, -1, 0xFFFF, 2, 256, -1], 2)
        # pmullw low words
        self.check(0xD5, "pmullw", left, right,
                   pack([12, -10, 65534, -32768, 1, 0, 0, 1], 2))
        # pmulhw signed high words: 12>>16=0, -10>>16=-1,
        # 65534>>16=0, 32768>>16=0, (-1*-1)=1>>16=0,
        # (-32768*2)=-65536>>16=-1, 65536>>16=1, 1>>16=0
        self.check(0xE5, "pmulhw", left, right,
                   pack([0, -1, 0, 0, 0, -1, 1, 0], 2))
        # pmulhuw unsigned high: 12, 0xFFFE*5=327670>>16=4,
        # 65534>>16=0, 32768*65535>>16=32767,
        # 65535^2>>16=65534, 32768*2>>16=1, 65536>>16=1,
        # 65535^2>>16=65534
        self.check(0xE4, "pmulhuw", left, right,
                   pack([0, 4, 0, 32767, 65534, 1, 1, 65534], 2))

    def test_packed_average(self):
        left_b = pack([0, 1, 255, 10] + [100] * 12, 1)
        right_b = pack([0, 2, 255, 11] + [101] * 12, 1)
        self.check(0xE0, "pavgb", left_b, right_b,
                   pack([0, 2, 255, 11] + [101] * 12, 1))
        left_w = pack([0, 1, 65535, 10, 100, 200, 300, 400], 2)
        right_w = pack([0, 2, 65535, 11, 101, 201, 301, 401], 2)
        self.check(0xE3, "pavgw", left_w, right_w,
                   pack([0, 2, 65535, 11, 101, 201, 301, 401], 2))

    def test_psadbw(self):
        left = pack([10, 0, 255, 5, 5, 5, 5, 5] + [0] * 8, 1)
        right = pack([0, 10, 0, 5, 10, 0, 5, 5] + [255] * 8, 1)
        # low half: 10+10+255+0+5+5+0+0=285; high: 8*255=2040
        self.check(0xF6, "psadbw", left, right, 285 | (2040 << 64))

if __name__ == "__main__":
    unittest.main()
