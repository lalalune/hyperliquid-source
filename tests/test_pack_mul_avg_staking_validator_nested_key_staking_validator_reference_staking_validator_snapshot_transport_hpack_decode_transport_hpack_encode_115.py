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
SKIP = {'staking_validator_nested_key115': ['pmulhuw', 'pmulhw', 'pmullw'], 'staking_validator_snapshot115': ['pmulhuw', 'pmulhw', 'pmullw'], 'transport_hpack_decode_115': ['pmulhuw', 'pmulhw', 'pmullw'], 'transport_hpack_encode_115': ['pmulhuw', 'pmulhw', 'pmullw']}
OPS = [(0x63, "packsswb"), (0x67, "packuswb"), (0x6B, "packssdw"),
       (0xE5, "pmulhw"), (0xE4, "pmulhuw"), (0xD5, "pmullw"),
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


class PackMulAvgTests(unittest.TestCase):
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

    def test_packsswb(self):
        left = pack([127, 128, -129, -128, 0, 1000, -1000, 42], 2)
        right = pack([-1, 255, 256, -256, 127, -127, 1, -2], 2)
        expected = pack([127, 127, -128, -128, 0, 127, -128, 42,
                         -1, 127, 127, -128, 127, -127, 1, -2], 1)
        self.check(0x63, "packsswb", left, right, expected)

    def test_packuswb(self):
        left = pack([0, 255, 256, -1, 100, 1000, -1000, 42], 2)
        right = pack([1, 254, 300, -300, 127, 128, -128, 2], 2)
        expected = pack([0, 255, 255, 0, 100, 255, 0, 42,
                         1, 254, 255, 0, 127, 128, 0, 2], 1)
        self.check(0x67, "packuswb", left, right, expected)

    def test_packssdw(self):
        left = pack([32767, 32768, -32769, -32768], 4)
        right = pack([0, 100000, -100000, 42], 4)
        expected = pack([32767, 32767, -32768, -32768,
                         0, 32767, -32768, 42], 2)
        self.check(0x6B, "packssdw", left, right, expected)

    def test_pmul(self):
        left = pack([2, -2, 32767, -32768, 256, -256, 0, 100], 2)
        right = pack([3, 3, 2, -1, 256, 256, 999, -100], 2)
        self.check(0xD5, "pmullw", left, right,
                   pack([6, -6, -2, -32768, 0, 0, 0, -10000], 2))
        self.check(0xE5, "pmulhw", left, right,
                   pack([0, -1, 0, 0, 1, -1, 0, -1], 2))
        uleft = pack([65535, 32768, 256, 2, 0, 40000, 1, 65535], 2)
        uright = pack([65535, 2, 256, 3, 999, 40000, 65535, 1], 2)
        self.check(0xE4, "pmulhuw", uleft, uright,
                   pack([65534, 1, 1, 0, 0, 24414, 0, 0], 2))

    def test_pavg(self):
        left = pack([0, 255, 10, 11, 100, 1, 2, 254] + [0] * 8, 1)
        right = pack([0, 255, 11, 10, 101, 2, 2, 255] + [0] * 8, 1)
        self.check(0xE0, "pavgb", left, right,
                   pack([0, 255, 11, 11, 101, 2, 2, 255] + [0] * 8, 1))
        leftw = pack([0, 65535, 10, 11, 1000, 1, 2, 65534], 2)
        rightw = pack([0, 65535, 11, 10, 1001, 2, 2, 65535], 2)
        self.check(0xE3, "pavgw", leftw, rightw,
                   pack([0, 65535, 11, 11, 1001, 2, 2, 65535], 2))

    def test_psadbw(self):
        left = pack([10, 0, 255, 3, 4, 5, 6, 7,
                     100, 100, 100, 100, 100, 100, 100, 100], 1)
        right = pack([0, 10, 0, 3, 14, 5, 16, 7,
                      0, 200, 50, 150, 100, 0, 200, 100], 1)
        # low: 10+10+255+0+10+0+10+0=295; high: 100+100+50+50+0+100+100+0=500
        self.check(0xF6, "psadbw", left, right, 295 | (500 << 64))


if __name__ == "__main__":
    unittest.main()
