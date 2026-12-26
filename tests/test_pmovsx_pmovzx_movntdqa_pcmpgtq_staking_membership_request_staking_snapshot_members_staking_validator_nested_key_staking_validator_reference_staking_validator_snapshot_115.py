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
SKIP = {}
ENC = {
    "pmovsxbw": [0x66, 0x0F, 0x38, 0x20, 0xC1],
    "pmovsxbd": [0x66, 0x0F, 0x38, 0x21, 0xC1],
    "pmovsxbq": [0x66, 0x0F, 0x38, 0x22, 0xC1],
    "pmovsxwd": [0x66, 0x0F, 0x38, 0x23, 0xC1],
    "pmovsxwq": [0x66, 0x0F, 0x38, 0x24, 0xC1],
    "pmovsxdq": [0x66, 0x0F, 0x38, 0x25, 0xC1],
    "movntdqa": [0x66, 0x0F, 0x38, 0x2A, 0xC1],
    "pmovzxbw": [0x66, 0x0F, 0x38, 0x30, 0xC1],
    "pmovzxbd": [0x66, 0x0F, 0x38, 0x31, 0xC1],
    "pmovzxbq": [0x66, 0x0F, 0x38, 0x32, 0xC1],
    "pmovzxwd": [0x66, 0x0F, 0x38, 0x33, 0xC1],
    "pmovzxwq": [0x66, 0x0F, 0x38, 0x34, 0xC1],
    "pmovzxdq": [0x66, 0x0F, 0x38, 0x35, 0xC1],
    "pcmpgtq": [0x66, 0x0F, 0x38, 0x37, 0xC1],
}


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


def pack(vals, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(vals))


class PmovsxPmovzxMovntdqaPcmpgtqTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, ENC[op], {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_widening(self):
        src = pack([1, -2, 127, -128, 0, 10, -10, 20], 1)
        self.check("pmovsxbw", 0, src, pack([1, -2, 127, -128, 0, 10, -10, 20], 2))
        self.check("pmovzxbw", 0, src, pack([1, 254, 127, 128, 0, 10, 246, 20], 2))
        self.check("pmovsxbd", 0, src, pack([1, -2, 127, -128], 4))
        self.check("pmovzxbd", 0, src, pack([1, 254, 127, 128], 4))
        self.check("pmovsxbq", 0, src, pack([1, -2], 8))
        self.check("pmovzxbq", 0, src, pack([1, 254], 8))
        words = pack([1000, -2000, 32767, -32768], 2)
        self.check("pmovsxwd", 0, words, pack([1000, -2000, 32767, -32768], 4))
        self.check("pmovzxwd", 0, words, pack([1000, 63536, 32767, 32768], 4))
        self.check("pmovsxwq", 0, words, pack([1000, -2000], 8))
        self.check("pmovzxwq", 0, words, pack([1000, 63536], 8))
        dwords = pack([70000, -80000], 4)
        self.check("pmovsxdq", 0, dwords, pack([70000, -80000], 8))
        self.check("pmovzxdq", 0, dwords, pack([70000, 4294887296], 8))

    def test_movntdqa_pcmpgtq(self):
        src = pack([10, 20, 30, 40], 4)
        self.check("movntdqa", 0, src, src)
        self.check("pcmpgtq", pack([6, 0], 8), pack([5, -1], 8),
                   pack([-1, -1], 8))
        self.check("pcmpgtq", pack([5, -5], 8), pack([5, -2], 8), 0)

if __name__ == "__main__":
    unittest.main()
