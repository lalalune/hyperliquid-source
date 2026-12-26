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


# dest xmm1, SRC1 xmm2 (scalar), source xmm3, imm8=0
CASES = {'vrndscaleps': [0x62, 0xF3, 0x7D, 0x08, 0x08, 0xCB, 0x00],
         'vrndscalepd': [0x62, 0xF3, 0xFD, 0x08, 0x09, 0xCB, 0x00],
         'vrndscaless': [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0xCB, 0x00],
         'vrndscalesd': [0x62, 0xF3, 0xED, 0x08, 0x0B, 0xCB, 0x00]}


def pack32(lanes):
    return int.from_bytes(struct.pack("<4f", *lanes), "little")


def pack64(lanes):
    return int.from_bytes(struct.pack("<2d", *lanes), "little")


def unpack32(value):
    return struct.unpack("<4f", value.to_bytes(16, "little"))


def unpack64(value):
    return struct.unpack("<2d", value.to_bytes(16, "little"))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 0 if op.endswith(("ps", "pd")) else 2)
                    self.assertEqual(row.target, 0)
                    self.assertEqual(row.size, 7)
                    for p2 in (0x09, 0x28, 0x48, 0x88, 0x18, 0x00):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, raw[:3] + [p2] + raw[4:])
                    for bad in ([0x62, 0xF2, raw[2], 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xF7, raw[2], 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xE3, raw[2], 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xF3, raw[2] & ~3, 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xF3, raw[2] & ~4, 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xF3, raw[2] ^ 0x80, 0x08, raw[4], 0xCB, 0],
                                [0x62, 0xF3, raw[2], 0x08, 0x0C, 0xCB, 0],
                                [0x66] + raw):
                        with self.assertRaises(mod.EvidenceError):
                            dec(mod, bad)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Packed form with a non-reserved vvvv is rejected.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x08, 0xCB, 0])
                # Extended dest/source: vrndscaleps xmm9, xmm10, 5.
                row = dec(mod, [0x62, 0x53, 0x7D, 0x08, 0x08, 0xCA, 5])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 10))
                self.assertEqual(row.target, 5)
                row = dec(mod, [0x62, 0xF3, 0xFD, 0x08, 0x09, 0x48, 0x01, 5])
                self.assertEqual(row.b[0], "m")
                self.assertEqual(row.target, 5)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = pack32([1.375, 1.25, 2.5, -2.5])
                # imm8[1:0]: nearest even, down, up, truncate.
                for imm, want in ((0, (1.0, 1.0, 2.0, -2.0)),
                                  (1, (1.0, 1.0, 2.0, -3.0)),
                                  (2, (2.0, 2.0, 3.0, -2.0)),
                                  (3, (1.0, 1.0, 2.0, -2.0)),
                                  (5, (1.0, 1.0, 2.0, -2.0)),
                                  (16, (1.5, 1.0, 2.5, -2.5)),
                                  (32, (1.5, 1.25, 2.5, -2.5)),
                                  (48, (1.375, 1.25, 2.5, -2.5))):
                    raw = CASES["vrndscaleps"][:6] + [imm]
                    m = run(mod, raw, {3: src})
                    self.assertEqual(unpack32(m.xmm[1]), want)
                # Specials: inf, quieted sNaN, -0, denormal to +0.
                special = (0x7F800001 | 0x7F800000 << 32
                           | 0x80000000 << 64 | 0x00000001 << 96)
                m = run(mod, CASES["vrndscaleps"], {3: special})
                self.assertEqual(m.xmm[1], 0x7FC00001 | 0x7F800000 << 32
                                 | 0x80000000 << 64)
                m = run(mod, CASES["vrndscalepd"],
                        {3: pack64([1.375, -2.5])})
                self.assertEqual(unpack64(m.xmm[1]), (1.0, -2.0))
                # Scalar forms keep SRC1 upper bits.
                m = run(mod, CASES["vrndscaless"],
                        {2: pack32([6.0, 7.0, 8.0, 9.0]),
                         3: pack32([2.5, 0.0, 0.0, 0.0])})
                self.assertEqual(unpack32(m.xmm[1]), (2.0, 7.0, 8.0, 9.0))
                m = run(mod, CASES["vrndscalesd"],
                        {2: pack64([8.0, 9.0]), 3: pack64([2.5, 0.0])})
                self.assertEqual(unpack64(m.xmm[1]), (2.0, 9.0))
                # Memory sources, packed and scalar.
                m = run(mod, [0x62, 0xF3, 0x7D, 0x08, 0x08, 0x08, 0],
                        {}, {0: 0x1000}, {0x1000: src})
                self.assertEqual(unpack32(m.xmm[1]), (1.0, 1.0, 2.0, -2.0))
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x0A, 0x08, 0],
                        {2: pack32([6.0, 7.0, 8.0, 9.0])},
                        {0: 0x1000}, {0x1000: pack32([2.5, 0.0, 0.0, 0.0])})
                self.assertEqual(unpack32(m.xmm[1]), (2.0, 7.0, 8.0, 9.0))

if __name__ == "__main__":
    unittest.main()
