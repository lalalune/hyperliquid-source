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


class PackUnpackHighTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for opcode, op in [(0x68, "punpckhbw"), (0x69, "punpckhwd"),
                               (0x6A, "punpckhdq"), (0x6D, "punpckhqdq"),
                               (0x63, "packsswb"), (0x6B, "packssdw"),
                               (0x67, "packuswb")]:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def test_unpack_high(self):
        a = int.from_bytes(bytes(range(16)), "little")
        b = int.from_bytes(bytes(range(16, 32)), "little")
        hbw = int.from_bytes(bytes(x for pair in zip(range(8, 16), range(24, 32)) for x in pair), "little")
        cases = [(0x68, hbw),
                 (0x69, sum((((a if i % 2 == 0 else b) >> (64 + 16 * (i // 2))) & 0xFFFF) << (16 * i) for i in range(8))),
                 (0x6A, ((a >> 64) & 0xFFFFFFFF) | ((b >> 64) & 0xFFFFFFFF) << 32 | ((a >> 96) & 0xFFFFFFFF) << 64 | ((b >> 96) & 0xFFFFFFFF) << 96),
                 (0x6D, (a >> 64) | (b >> 64) << 64)]
        for mod in MODS:
            for opcode, expected in cases:
                with self.subTest(mod=mod.__name__, opcode=opcode):
                    m = run(mod, [0x66, 0x0F, opcode, 0xC1], {0: a, 1: b})
                    self.assertEqual(m.xmm[0], expected)

    def test_pack_saturate(self):
        words_a = [0, 100, 200, -1, -200, 32767, -32768, 127]
        words_b = [255, 256, -128, -129, 50, -50, 1000, -1000]
        a = sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words_a))
        b = sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words_b))
        ss = bytes(min(127, max(-128, w)) & 0xFF for w in words_a + words_b)
        us = bytes(min(255, max(0, w)) for w in words_a + words_b)
        dwords_a = [0, 40000, -40000, 32767]
        dwords_b = [-32768, 100000, -100000, 12345]
        da = sum((w & 0xFFFFFFFF) << (32 * i) for i, w in enumerate(dwords_a))
        db = sum((w & 0xFFFFFFFF) << (32 * i) for i, w in enumerate(dwords_b))
        sd = sum((min(32767, max(-32768, w)) & 0xFFFF) << (16 * i)
                 for i, w in enumerate(dwords_a + dwords_b))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x63, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], int.from_bytes(ss, "little"))
                m = run(mod, [0x66, 0x0F, 0x67, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0], int.from_bytes(us, "little"))
                m = run(mod, [0x66, 0x0F, 0x6B, 0xC1], {0: da, 1: db})
                self.assertEqual(m.xmm[0], sd)


if __name__ == "__main__":
    unittest.main()
