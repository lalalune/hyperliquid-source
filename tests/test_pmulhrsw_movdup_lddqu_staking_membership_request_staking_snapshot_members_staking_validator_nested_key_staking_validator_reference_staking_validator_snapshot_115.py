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
    "pmulhrsw": [0x66, 0x0F, 0x38, 0x0B, 0xC1],
    "movsldup": [0xF3, 0x0F, 0x12, 0xC1],
    "movshdup": [0xF3, 0x0F, 0x16, 0xC1],
    "movddup": [0xF2, 0x0F, 0x12, 0xC1],
    "lddqu": [0xF2, 0x0F, 0xF0, 0xC1],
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


class PmulhrswMovdupLddquTests(unittest.TestCase):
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

    def test_pmulhrsw(self):
        left = pack([16384, -32768, 32767, 1000, 0, -16384, 8192, -8192], 2)
        right = pack([16384, -32768, 32767, -2000, 12345, 16384, 8192, 8192], 2)
        self.check("pmulhrsw", left, right,
                   pack([8192, -32768, 32766, -61, 0, -8192, 2048, -2048], 2))

    def test_movdup_lddqu(self):
        src = pack([10, 20, 30, 40], 4)
        self.check("movsldup", 0, src, pack([10, 10, 30, 30], 4))
        self.check("movshdup", 0, src, pack([20, 20, 40, 40], 4))
        self.check("movddup", 0, src, pack([10 | 20 << 32] * 2, 8))
        self.check("lddqu", 0, src, src)

if __name__ == "__main__":
    unittest.main()
