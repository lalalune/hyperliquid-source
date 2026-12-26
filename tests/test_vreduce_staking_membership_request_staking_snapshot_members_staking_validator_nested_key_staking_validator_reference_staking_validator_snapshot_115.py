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


CASES = {"vreduceps": [0x62, 0xF3, 0x7D, 0x08, 0x56, 0xCA, 0x03],
         "vreducepd": [0x62, 0xF3, 0xFD, 0x08, 0x56, 0xCA, 0x03],
         "vreducess": [0x62, 0xF3, 0x6D, 0x08, 0x57, 0xCB, 0x03],
         "vreducesd": [0x62, 0xF3, 0xED, 0x08, 0x57, 0xCB, 0x03]}


def f32(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def f64(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.target, 3)
                    if op in ("vreducess", "vreducesd"):
                        self.assertEqual((row.a, row.b, row.cc),
                                         (("x", 1), ("x", 3), 2))
                    else:
                        self.assertEqual((row.a, row.b, row.cc),
                                         (("x", 1), ("x", 2), None))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x08, 0x56, 0x48, 0x04, 0x10])
                self.assertEqual((row.b[0], row.b[4], row.target),
                                 ("m", 64, 16))
                for raw in ([0x62, 0xF3, 0x7D, 0x09, 0x56, 0xCA, 0x00],
                            [0x62, 0xF3, 0x7D, 0x28, 0x56, 0xCA, 0x00],
                            [0x62, 0xF3, 0x7E, 0x08, 0x56, 0xCA, 0x00],
                            [0x62, 0xF3, 0x6D, 0x08, 0x56, 0xCA, 0x00],
                            [0x62, 0xF3, 0x7D, 0x08, 0x56, 0xCA, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src = [10.5, 0.75, -2.5, 3.5]
        by_imm = {0: [0.5, -0.25, -0.5, -0.5],
                  1: [0.5, 0.75, 0.5, 0.5],
                  2: [-0.5, -0.25, -0.5, -0.5],
                  3: [0.5, 0.75, -0.5, 0.5],
                  16: [0.0, -0.25, 0.0, 0.0]}
        for mod in MODS:
            for imm, expected in by_imm.items():
                with self.subTest(mod=mod.__name__, imm=imm):
                    raw = CASES["vreduceps"][:-1] + [imm]
                    m = run(mod, raw, {2: f32(src)})
                    self.assertEqual(m.xmm[1], f32(expected))
            with self.subTest(mod=mod.__name__, op="vreducepd"):
                raw = CASES["vreducepd"][:-1] + [0]
                m = run(mod, raw, {2: f64([1000.5, -1000.5])})
                self.assertEqual(m.xmm[1], f64([0.5, -0.5]))
            with self.subTest(mod=mod.__name__, op="vreducess"):
                raw = CASES["vreducess"][:-1] + [0]
                upper = f32([0, 1.25, 2.5, 3.75])
                m = run(mod, raw, {2: upper, 3: f32([10.5, 9, 9, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32([0.5]))
            with self.subTest(mod=mod.__name__, op="vreducesd"):
                raw = CASES["vreducesd"][:-1] + [3]
                upper = f64([0, 1.25])
                m = run(mod, raw, {2: upper, 3: f64([-2.5, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFFFFFFFFFF)
                                 | f64([-0.5]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x56, 0x48, 0x04, 0x10],
                        {}, {0: 0x1000}, {0x1040: f32(src)})
                self.assertEqual(m.xmm[1], f32(by_imm[16]))


if __name__ == "__main__":
    unittest.main()
