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
OPS = [(0xD4, "paddq"), (0xFB, "psubq"), (0xF4, "pmuludq"),
       (0xF5, "pmaddwd")]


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


class PaddqPsubqPmuludqPmaddwdTests(unittest.TestCase):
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

    def test_paddq_psubq_wrap(self):
        left = pack([0xFFFFFFFFFFFFFFFF, 5], 8)
        right = pack([1, 7], 8)
        self.check(0xD4, "paddq", left, right, pack([0, 12], 8))
        self.check(0xFB, "psubq", left, right,
                   pack([0xFFFFFFFFFFFFFFFE, -2], 8))

    def test_pmuludq(self):
        # low dwords only: 0xFFFFFFFF*2 and 3*0xFFFFFFFF;
        # high dwords of the sources must be ignored
        left = pack([0x12345678FFFFFFFF, 0xABCDEF0000000003], 8)
        right = pack([0x9999999900000002, 0x11111111FFFFFFFF], 8)
        self.check(0xF4, "pmuludq", left, right,
                   pack([0x1FFFFFFFE, 0x2FFFFFFFD], 8))

    def test_pmaddwd(self):
        left = pack([3, -2, 32767, 32767, -32768, -32768, 0, 100], 2)
        right = pack([4, 5, 1, 1, -1, -1, 12345, -3], 2)
        # 12-10=2; 32767+32767=65534; 32768+32768=65536; 0-300=-300
        self.check(0xF5, "pmaddwd", left, right,
                   pack([2, 65534, 65536, -300], 4))

if __name__ == "__main__":
    unittest.main()
