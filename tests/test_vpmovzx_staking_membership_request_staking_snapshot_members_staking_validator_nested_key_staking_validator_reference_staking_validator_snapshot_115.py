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


CASES = {'vpmovzxbw': [196, 226, 121, 48, 193], 'vpmovzxbd': [196, 226, 121, 49, 193], 'vpmovzxbq': [196, 226, 121, 50, 193], 'vpmovzxwd': [196, 226, 121, 51, 193], 'vpmovzxwq': [196, 226, 121, 52, 193], 'vpmovzxdq': [196, 226, 121, 53, 193]}


def pack(lanes, size):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (8 * size * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1))
                    mem = raw[:-1] + [0]
                    self.assertEqual(dec(mod, mem).op, op)
        # Extended registers: vpmovzxbw xmm8, xmm9.
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [196, 66, 121, 48, 193])
                self.assertEqual((row.a, row.b), (("x", 8), ("x", 9)))
                # VEX.vvvv is reserved (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [196, 226, 113, 48, 193])

    def test_execute(self):
        # (op, source xmm1, expected xmm0); high source bits set
        # where they must be ignored, sign bits set to prove
        # zero-extension rather than sign-extension.
        cases = [
            ("vpmovzxbw", 0x0807060504030201,
             pack([1, 2, 3, 4, 5, 6, 7, 8], 2)),
            ("vpmovzxbd", 0xFFFFFFFF04030201,
             pack([1, 2, 3, 4], 4)),
            ("vpmovzxbq", 0xFFFFFFFFFFFF8001,
             pack([0x01, 0x80], 8)),
            ("vpmovzxwd", pack([0x8001, 0x8002, 0x8003, 0x8004], 2),
             pack([0x8001, 0x8002, 0x8003, 0x8004], 4)),
            ("vpmovzxwq", 0xFFFFFFFF8000FFFF,
             pack([0xFFFF, 0x8000], 8)),
            ("vpmovzxdq", pack([0xFFFFFFFF, 0x80000000], 4),
             pack([0xFFFFFFFF, 0x80000000], 8)),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, src, expected in cases:
                    m = run(mod, CASES[op], {0: (1 << 128) - 1, 1: src})
                    self.assertEqual(m.xmm[0], expected, op)
                # Memory forms read only the source size: bytes
                # past it are sentinel 0xFF and must not leak in.
                mem_cases = [
                    ("vpmovzxbw", 0x0807060504030201,
                     pack([1, 2, 3, 4, 5, 6, 7, 8], 2)),
                    ("vpmovzxbd", 0xFFFFFFFF04030201,
                     pack([1, 2, 3, 4], 4)),
                    ("vpmovzxbq", 0xFFFFFFFFFFFF8001,
                     pack([0x01, 0x80], 8)),
                    ("vpmovzxwd", 0x8004800380028001,
                     pack([0x8001, 0x8002, 0x8003, 0x8004], 4)),
                    ("vpmovzxwq", 0xFFFFFFFF8000FFFF,
                     pack([0xFFFF, 0x8000], 8)),
                    ("vpmovzxdq", 0x80000000FFFFFFFF,
                     pack([0xFFFFFFFF, 0x80000000], 8)),
                ]
                for op, mem, expected in mem_cases:
                    raw = CASES[op][:-1] + [0]
                    m = run(mod, raw, {0: (1 << 128) - 1},
                            {0: 0x1000}, {0x1000: mem})
                    self.assertEqual(m.xmm[0], expected, op + " mem")

if __name__ == "__main__":
    unittest.main()
