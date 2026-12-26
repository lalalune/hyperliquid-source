import pathlib
import struct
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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]

class SseMiscTests(unittest.TestCase):
    def test_decode(self):
        cases = {"pmaddubsw": [0x66, 0x0F, 0x38, 0x04, 0xC1],
                 "pshufhw": [0xF3, 0x0F, 0x70, 0xC1, 0x1B],
                 "movntdq": [0x66, 0x0F, 0xE7, 0x00],
                 "movntps": [0x0F, 0x2B, 0x00],
                 "movntpd": [0x66, 0x0F, 0x2B, 0x00],
                 "cvtdq2ps": [0x0F, 0x5B, 0xC1],
                 "cvtps2dq": [0x66, 0x0F, 0x5B, 0xC1],
                 "cvttps2dq": [0xF3, 0x0F, 0x5B, 0xC1]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # pmaddubsw xmm0, xmm1: unsigned 2,3 x signed 4,-1
                m = run(mod, [0x66, 0x0F, 0x38, 0x04, 0xC1],
                        {0: 2 | 3 << 8, 1: 4 | 0xFF << 8})
                self.assertEqual(m.xmm[0], 5)
                # saturation: 255*127 + 255*127 clamps to 0x7FFF
                m.xmm[0] = 0xFFFF
                m.xmm[1] = 0x7F7F
                m.step(dec(mod, [0x66, 0x0F, 0x38, 0x04, 0xC1]))
                self.assertEqual(m.xmm[0], 0x7FFF)
                # pshufhw xmm0, xmm1, 0x1B reverses the high words
                src = sum(i << (16 * i) for i in range(8))
                m.xmm[1] = src
                m.step(dec(mod, [0xF3, 0x0F, 0x70, 0xC1, 0x1B]))
                expect = sum(w << (16 * i) for i, w in
                             enumerate([0, 1, 2, 3, 7, 6, 5, 4]))
                self.assertEqual(m.xmm[0], expect)
                # non-temporal stores via FakeMemory
                for raw in ([0x66, 0x0F, 0xE7, 0x00],
                            [0x0F, 0x2B, 0x00],
                            [0x66, 0x0F, 0x2B, 0x00]):
                    m.regs[0] = 0x4000
                    m.xmm[0] = 0x0123456789ABCDEFFEDCBA9876543210
                    m.memory.write(0x4000, 16, 0)
                    m.step(dec(mod, raw))
                    self.assertEqual(
                        m.memory.read(0x4000, 16),
                        0x0123456789ABCDEFFEDCBA9876543210)
                # cvtdq2ps xmm0, xmm1
                m.xmm[1] = 1 | ((1 << 32) - 2) << 32
                m.step(dec(mod, [0x0F, 0x5B, 0xC1]))
                self.assertEqual(m.xmm[0],
                                 f32(1.0) | f32(-2.0) << 32)
                # cvtps2dq rounds to nearest even
                m.xmm[1] = (f32(1.6) | f32(-1.6) << 32
                            | f32(2.5) << 64 | f32(-2.5) << 96)
                m.step(dec(mod, [0x66, 0x0F, 0x5B, 0xC1]))
                self.assertEqual(
                    m.xmm[0],
                    2 | ((1 << 32) - 2) << 32 | 2 << 64
                    | ((1 << 32) - 2) << 96)
                # cvttps2dq truncates
                m.xmm[1] = f32(1.9) | f32(-1.9) << 32
                m.step(dec(mod, [0xF3, 0x0F, 0x5B, 0xC1]))
                self.assertEqual(m.xmm[0],
                                 1 | ((1 << 32) - 1) << 32)

if __name__ == "__main__":
    unittest.main()
