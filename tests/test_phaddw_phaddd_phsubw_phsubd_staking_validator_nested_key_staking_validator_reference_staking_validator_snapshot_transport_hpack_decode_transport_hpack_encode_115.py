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
OPS = [(0x01, "phaddw"), (0x02, "phaddd"), (0x05, "phsubw"),
       (0x06, "phsubd")]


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


class PhaddwPhadddPhsubwPhsubdTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for opcode, op in OPS:
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, 0x38, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, opcode, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, [0x66, 0x0F, 0x38, opcode, 0xC1],
                        {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_phaddw_phsubw(self):
        left = pack([1, 2, -3, 4, 32767, 1, -32768, -1], 2)
        right = pack([10, -20, 30, 40, 5, 6, 7, 8], 2)
        # low half from dest pairs, high half from src pairs;
        # 32767+1 and -32768-1 wrap in 16 bits
        self.check(0x01, "phaddw", left, right,
                   pack([3, 1, -32768, 32767, -10, 70, 11, 15], 2))
        self.check(0x05, "phsubw", left, right,
                   pack([-1, -7, 32766, -32767, 30, -10, -1, -1], 2))

    def test_phaddd_phsubd(self):
        left = pack([100, -1, 2147483647, 1], 4)
        right = pack([-5, 5, 7, -7], 4)
        self.check(0x02, "phaddd", left, right,
                   pack([99, -2147483648, 0, 0], 4))
        self.check(0x06, "phsubd", left, right,
                   pack([101, 2147483646, -10, 14], 4))

if __name__ == "__main__":
    unittest.main()
