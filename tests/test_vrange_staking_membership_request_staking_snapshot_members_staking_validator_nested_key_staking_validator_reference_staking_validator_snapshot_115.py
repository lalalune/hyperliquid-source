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


CASES = {"vrangeps": [0x62, 0xF3, 0x6D, 0x08, 0x50, 0xCB, 0x00],
         "vrangepd": [0x62, 0xF3, 0xED, 0x08, 0x50, 0xCB, 0x05],
         "vrangess": [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB, 0x0A],
         "vrangesd": [0x62, 0xF3, 0xED, 0x08, 0x51, 0xCB, 0x0F]}


def f32(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def f64(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


def bits32(lanes):
    return sum(v << (32 * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc, row.target),
                                     (("x", 1), ("x", 3), 2, raw[6]))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x50, 0x48, 0x04, 0x07])
                self.assertEqual((row.b[0], row.b[4], row.target), ("m", 64, 7))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x51, 0x48, 0x04, 0x07])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x51, 0x48, 0x04, 0x07])
                self.assertEqual((row.b[0], row.b[4]), ("m", 32))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x50, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6D, 0x28, 0x50, 0xCB, 0x00],
                            [0x62, 0xF3, 0x6C, 0x08, 0x50, 0xCB, 0x00],
                            [0x62, 0xF2, 0x6D, 0x08, 0x50, 0xCB, 0x00],
                            [0x62, 0xE3, 0x6D, 0x08, 0x50, 0xCB, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vrangeps"):
                a = f32([-7.0, 5.0, -2.0, 3.0])
                b = f32([2.0, -1.0, 6.0, -4.0])
                for imm, want in ((0x00, [-7.0, 1.0, -2.0, 4.0]),
                                  (0x05, [2.0, 5.0, 6.0, 3.0]),
                                  (0x0A, [2.0, 1.0, 2.0, 3.0]),
                                  (0x0F, [-7.0, -5.0, -6.0, -4.0]),
                                  (0xF5, [2.0, 5.0, 6.0, 3.0])):
                    raw = CASES["vrangeps"][:6] + [imm]
                    m = run(mod, raw, {2: a, 3: b})
                    self.assertEqual(m.xmm[1], f32(want))
                m = run(mod, CASES["vrangeps"][:6] + [0x06],
                        {2: bits32([0x40A00000, 0xC0A00000, 0, 0x80000000]),
                         3: bits32([0xC0A00000, 0x40A00000, 0x80000000, 0])})
                self.assertEqual(m.xmm[1], bits32(
                    [0xC0A00000, 0xC0A00000, 0x80000000, 0x80000000]))
                m = run(mod, CASES["vrangeps"][:6] + [0x07],
                        {2: bits32([0x40A00000, 0xC0A00000, 0, 0x80000000]),
                         3: bits32([0xC0A00000, 0x40A00000, 0x80000000, 0])})
                self.assertEqual(m.xmm[1], bits32(
                    [0x40A00000, 0x40A00000, 0, 0]))
                m = run(mod, CASES["vrangeps"][:6] + [0x08],
                        {2: bits32([0x7FC00002, 0x7F800001, 0x40A00000,
                                    0xFFC00002]),
                         3: bits32([0xFFC00004, 0x40A00000, 0x7FC00003,
                                    0xFF800006])})
                self.assertEqual(m.xmm[1], bits32(
                    [0x7FC00002, 0x7FC00001, 0x40A00000, 0xFFC00006]))
            with self.subTest(mod=mod.__name__, op="vrangepd"):
                m = run(mod, CASES["vrangepd"],
                        {2: f64([5.0, -2.0]), 3: f64([-1.0, 6.0])})
                self.assertEqual(m.xmm[1], f64([5.0, 6.0]))
                m = run(mod, CASES["vrangepd"][:6] + [0x00],
                        {2: f64([5.0, -2.0]), 3: f64([-1.0, 6.0])})
                self.assertEqual(m.xmm[1], f64([1.0, -2.0]))
            with self.subTest(mod=mod.__name__, op="vrangess"):
                upper = f32([0, 7.0, 8.0, 9.0])
                m = run(mod, CASES["vrangess"][:6] + [0x08],
                        {2: (upper & ~0xFFFFFFFF) | f32([-3.0]),
                         3: f32([5.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32([3.0]))
                m = run(mod, CASES["vrangess"][:6] + [0x01],
                        {2: (upper & ~0xFFFFFFFF) | f32([-3.0]),
                         3: f32([5.0, 1.0, 1.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32([-5.0]))
            with self.subTest(mod=mod.__name__, op="vrangesd"):
                upper = f64([0, 7.0])
                m = run(mod, CASES["vrangesd"][:6] + [0x0D],
                        {2: (upper & ~0xFFFFFFFFFFFFFFFF) | f64([-3.0]),
                         3: f64([5.0, 1.0])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFFFFFFFFFF) | f64([-5.0]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x50, 0x48, 0x04, 0x00],
                        {2: f32([-7.0, 5.0, -2.0, 3.0])}, {0: 0x1000},
                        {0x1040: f32([2.0, -1.0, 6.0, -4.0])})
                self.assertEqual(m.xmm[1], f32([-7.0, 1.0, -2.0, 4.0]))


if __name__ == "__main__":
    unittest.main()
