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


# vroundps xmm0, xmm1, 1 / vroundpd xmm0, xmm1, 2 /
# vroundss xmm0, xmm1, xmm2, 3 / vroundsd xmm0, xmm1, xmm2, 0
CASES = {"vroundps": [0xC4, 0xE3, 0x79, 0x08, 0xC1, 0x01],
         "vroundpd": [0xC4, 0xE3, 0x79, 0x09, 0xC1, 0x02],
         "vroundss": [0xC4, 0xE3, 0x71, 0x0A, 0xC2, 0x03],
         "vroundsd": [0xC4, 0xE3, 0x71, 0x0B, 0xC2, 0x00]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


def pack64(values):
    return sum(f64(v) << (64 * i) for i, v in enumerate(values))


def lanes32(value):
    return [struct.unpack("<f", struct.pack("<I", (value >> (32 * i)) & 0xFFFFFFFF))[0]
            for i in range(4)]


def lanes64(value):
    return [struct.unpack("<d", struct.pack("<Q", (value >> (64 * i)) & 0xFFFFFFFFFFFFFFFF))[0]
            for i in range(2)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.target, raw[5])
                    # scalar forms carry vvvv=xmm1, packed reserve it
                    self.assertEqual(row.cc, 1 if op in ("vroundss", "vroundsd") else 0)

    def test_execute_packed(self):
        src32 = pack32([1.5, 2.5, -1.5, -2.5])
        want32 = {0: [2.0, 2.0, -2.0, -2.0], 1: [1.0, 2.0, -2.0, -3.0],
                   2: [2.0, 3.0, -1.0, -2.0], 3: [1.0, 2.0, -1.0, -2.0]}
        src64 = pack64([1.5, -1.5])
        want64 = {0: [2.0, -2.0], 1: [1.0, -2.0],
                   2: [2.0, -1.0], 3: [1.0, -1.0]}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mode in range(4):
                    raw = CASES["vroundps"][:5] + [mode]
                    m = run(mod, raw, {1: src32})
                    self.assertEqual(lanes32(m.xmm[0]), want32[mode])
                    raw = CASES["vroundpd"][:5] + [mode]
                    m = run(mod, raw, {1: src64})
                    self.assertEqual(lanes64(m.xmm[0]), want64[mode])
                # imm8[2] set: MXCSR default nearest-even wins
                # over imm8[1:0]=3
                raw = CASES["vroundps"][:5] + [0x07]
                m = run(mod, raw, {1: src32})
                self.assertEqual(lanes32(m.xmm[0]), want32[0])
                # inf / -inf pass through, sNaN is quieted with
                # payload kept, -0.2 floors to -1
                special = (0x7F800000 | 0xFF800000 << 32
                           | 0x7FA00001 << 64 | f32(-0.2) << 96)
                raw = CASES["vroundps"][:5] + [1]
                m = run(mod, raw, {1: special})
                got = [(m.xmm[0] >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
                self.assertEqual(got, [0x7F800000, 0xFF800000,
                                       0x7FE00001, f32(-1.0)])
                # ceil(-0.2) is -0.0, sign kept; -0.0 stays -0.0
                raw = CASES["vroundpd"][:5] + [2]
                m = run(mod, raw, {1: pack64([-0.2, -0.0])})
                self.assertEqual(m.xmm[0], 0x8000000000000000
                                 | 0x8000000000000000 << 64)

    def test_execute_scalar(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vroundss: low lane rounded from xmm2, upper
                # 96 bits from vvvv (xmm1), not the destination
                upper = 0xAABBCCDD << 32 | 0x11223344 << 64 | 0x55667788 << 96
                raw = CASES["vroundss"][:5] + [0]
                m = run(mod, raw, {0: 0xFF, 1: upper | f32(9.9),
                                   2: pack32([2.5, 7.0, 8.0, 9.0])})
                self.assertEqual(m.xmm[0], upper | f32(2.0))
                # nearest-even of -0.5 is -0.0
                m = run(mod, raw, {1: upper, 2: f32(-0.5)})
                self.assertEqual(m.xmm[0], upper | 0x80000000)
                # vroundsd: low qword rounded from xmm2, high
                # qword from vvvv (xmm1)
                raw = CASES["vroundsd"][:5] + [0]
                m = run(mod, raw, {0: 0xFF, 1: 0xDEADBEEFCAFEBABE << 64 | f64(9.9),
                                   2: pack64([-2.5, 7.0])})
                self.assertEqual(m.xmm[0], 0xDEADBEEFCAFEBABE << 64 | f64(-2.0))
                raw = CASES["vroundsd"][:5] + [1]
                m = run(mod, raw, {1: 0xDEADBEEFCAFEBABE << 64,
                                   2: pack64([-2.5, 7.0])})
                self.assertEqual(m.xmm[0], 0xDEADBEEFCAFEBABE << 64 | f64(-3.0))

if __name__ == "__main__":
    unittest.main()
