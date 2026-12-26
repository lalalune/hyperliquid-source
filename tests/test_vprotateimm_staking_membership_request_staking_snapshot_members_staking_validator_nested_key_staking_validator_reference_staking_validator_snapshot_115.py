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


# dest xmm1 (vvvv), r/m xmm3, imm8=5; /1 rol, /0 ror
CASES = {'vprold': [0x62, 0xF1, 0x75, 0x08, 0x72, 0xCB, 0x05],
         'vprolq': [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xCB, 0x05],
         'vprord': [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC3, 0x05],
         'vprorq': [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xC3, 0x05]}


def dwords(a, b, c, d):
    return a | b << 32 | c << 64 | d << 96


def qwords(lo, hi):
    return hi << 64 | lo


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.target, 5)
                    self.assertEqual(row.size, 7)
                    # L'L!=00, pp!=66, wrong map, writemask,
                    # zeroing, broadcast, V' extension and
                    # R' extension are not modelled; other
                    # 72 /n extensions are other opcodes.
                    for bad in ([0x62, 0xF1, raw[2], 0x28, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2] & 0xFC, 0x08, 0x72, raw[5], 0x05],
                                [0x62, 0xF2, raw[2], 0x08, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2], 0x0A, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2], 0x88, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2], 0x18, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2], 0x00, 0x72, raw[5], 0x05],
                                [0x62, 0xE1, raw[2], 0x08, 0x72, raw[5], 0x05],
                                [0x62, 0xF1, raw[2], 0x08, 0x72, raw[5] | 0x10, 0x05],
                                [0x62, 0x71, raw[2], 0x08, 0x72, raw[5], 0x05]):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xD1, 0x35, 0x08, 0x72, 0xCB, 0x05])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                row = dec(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0x08, 0x05])
                self.assertEqual(row.b[0], "m")

    def test_execute(self):
        src_d = dwords(0xFFFFFFFF, 5, 0x12345678, 0x80000001)
        src_q = qwords(0x0123456789ABCDEF, 0x8000000000000001)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Hardware-checked lane values (native
                # AVX512VL rol/ror intrinsics).
                m = run(mod, CASES["vprold"], {1: 0, 3: src_d})
                self.assertEqual(m.xmm[1], dwords(0xFFFFFFFF, 0xA0, 0x468ACF02, 0x30))
                m = run(mod, CASES["vprord"], {1: 0, 3: src_d})
                self.assertEqual(m.xmm[1], dwords(0xFFFFFFFF, 0x28000000, 0xC091A2B3, 0x0C000000))
                raw = CASES["vprolq"][:-1] + [13]
                m = run(mod, raw, {1: 0, 3: src_q})
                self.assertEqual(m.xmm[1], qwords(0x68ACF13579BDE024, 0x3000))
                raw = CASES["vprorq"][:-1] + [13]
                m = run(mod, raw, {1: 0, 3: src_q})
                self.assertEqual(m.xmm[1], qwords(0x6F78091A2B3C4D5E, 0x000C000000000000))
                # imm8 is masked to the element width:
                # rol32 by 37 equals rol32 by 5, by 32 is
                # the identity.
                raw = CASES["vprold"][:-1] + [37]
                m = run(mod, raw, {3: src_d})
                self.assertEqual(m.xmm[1], dwords(0xFFFFFFFF, 0xA0, 0x468ACF02, 0x30))
                raw = CASES["vprord"][:-1] + [32]
                m = run(mod, raw, {3: src_d})
                self.assertEqual(m.xmm[1], src_d)
                # Memory r/m form.
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0x08, 0x05],
                        {1: 0}, {0: 0x1000}, {0x1000: src_d})
                self.assertEqual(m.xmm[1], dwords(0xFFFFFFFF, 0xA0, 0x468ACF02, 0x30))
                # Extended registers; dest aliasing the
                # source still reads the old source.
                m = run(mod, [0x62, 0xD1, 0x35, 0x08, 0x72, 0xCB, 0x05],
                        {9: 0, 11: src_d})
                self.assertEqual(m.xmm[9], dwords(0xFFFFFFFF, 0xA0, 0x468ACF02, 0x30))
                m = run(mod, [0x62, 0xF1, 0x75, 0x08, 0x72, 0xC9, 0x05],
                        {1: src_d})
                self.assertEqual(m.xmm[1], dwords(0xFFFFFFFF, 0xA0, 0x468ACF02, 0x30))

if __name__ == "__main__":
    unittest.main()
