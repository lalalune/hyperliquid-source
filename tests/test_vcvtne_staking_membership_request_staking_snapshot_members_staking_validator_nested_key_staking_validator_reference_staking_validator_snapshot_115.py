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


# vcvtneps2bf16 xmm1, xmm2 ; B0 forms xmm1, [rax]
CASES = {'vcvtneps2bf16': [0xC4, 0xE2, 0x7A, 0x72, 0xCA],
         'vcvtneebf162ps': [0xC4, 0xE2, 0x7A, 0xB0, 0x08],
         'vcvtneobf162ps': [0xC4, 0xE2, 0x7B, 0xB0, 0x08],
         'vcvtneeph2ps': [0xC4, 0xE2, 0x79, 0xB0, 0x08],
         'vcvtneoph2ps': [0xC4, 0xE2, 0x78, 0xB0, 0x08]}


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (32 * i)
    return value


def pack16(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (16 * i)
    return value


def f32bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.size, 5)
                    # L=1 (256-bit) not modelled, W=1 and
                    # VEX.vvvv != 1111 are not these forms.
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:2] + [raw[2] | 4] + raw[3:])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:2] + [raw[2] | 0x80] + raw[3:])
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw[:2] + [raw[2] & ~8] + raw[3:])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/source for vcvtneps2bf16.
                row = dec(mod, [0xC4, 0x42, 0x7A, 0x72, 0xCA])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 10))
                # B0 forms are memory-source only (#UD on reg).
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xC4, 0xE2, 0x7A, 0xB0, 0xCA])
                # pp must be F3 for opcode 72.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0xC4, 0xE2, 0x79, 0x72, 0xCA])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # 1.0, -2.0, tie-to-even down (0x3F808000),
                # tie-to-even up (0x3F818000 -> 0x3F82).
                m = run(mod, CASES["vcvtneps2bf16"],
                        {2: pack32([0x3F800000, 0xC0000000,
                                    0x3F808000, 0x3F818000])})
                self.assertEqual(m.xmm[1],
                                 pack16([0x3F80, 0xC000, 0x3F80, 0x3F82]))
                # NaN quieted, inf kept, denormal flushed to
                # signed zero, -0 kept; upper 64 bits zero.
                m = run(mod, CASES["vcvtneps2bf16"],
                        {2: pack32([0x7FC00000, 0x7F800000,
                                    0x80000001, 0x80000000])})
                self.assertEqual(m.xmm[1],
                                 pack16([0x7FC0, 0x7F80, 0x8000, 0x8000]))
                # Memory source and extended registers.
                m = run(mod, [0xC4, 0xE2, 0x7A, 0x72, 0x08], {},
                        {0: 0x1000},
                        {0x1000: pack32([f32bits(1.5)] * 4)})
                self.assertEqual(m.xmm[1], pack16([0x3FC0] * 4))
                m = run(mod, [0xC4, 0x42, 0x7A, 0x72, 0xCA],
                        {10: pack32([f32bits(1.5)] * 4)})
                self.assertEqual(m.xmm[9], pack16([0x3FC0] * 4))
                # BF16 even/odd from memory: 1,2,-1,0.5 at even
                # indices, 4,-4,0.25,-0.5 at odd indices.
                mem = {0x1000: pack16([0x3F80, 0x4080, 0x4000, 0xC080,
                                       0xBF80, 0x3E80, 0x3F00, 0xBF00])}
                m = run(mod, CASES["vcvtneebf162ps"], {}, {0: 0x1000}, mem)
                self.assertEqual(m.xmm[1], pack32(
                    [f32bits(v) for v in (1.0, 2.0, -1.0, 0.5)]))
                m = run(mod, CASES["vcvtneobf162ps"], {}, {0: 0x1000}, mem)
                self.assertEqual(m.xmm[1], pack32(
                    [f32bits(v) for v in (4.0, -4.0, 0.25, -0.5)]))
                # FP16 even: 1, inf, -0, denormal flushed;
                # odd: 2, NaN quieted, -2, 0.5.
                mem = {0x1000: pack16([0x3C00, 0x4000, 0x7C00, 0x7E00,
                                       0x8000, 0xC000, 0x0001, 0x3800])}
                m = run(mod, CASES["vcvtneeph2ps"], {}, {0: 0x1000}, mem)
                self.assertEqual(m.xmm[1], pack32(
                    [f32bits(1.0), 0x7F800000, 0x80000000, 0]))
                m = run(mod, CASES["vcvtneoph2ps"], {}, {0: 0x1000}, mem)
                self.assertEqual(m.xmm[1], pack32(
                    [f32bits(2.0), 0x7FC00000,
                     f32bits(-2.0), f32bits(0.5)]))


if __name__ == "__main__":
    unittest.main()
