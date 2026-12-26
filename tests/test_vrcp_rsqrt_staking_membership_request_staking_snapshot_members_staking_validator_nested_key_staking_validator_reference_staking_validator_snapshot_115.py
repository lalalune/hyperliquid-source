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


# vrcpps/vrsqrtps xmm0, xmm1; vrcpss/vrsqrtss xmm0, xmm1, xmm2.
CASES = {'vrcpps': [197, 248, 83, 193], 'vrsqrtps': [197, 248, 82, 193],
         'vrcpss': [197, 242, 83, 194], 'vrsqrtss': [197, 242, 82, 194]}
# Three-byte VEX extended: xmm8 dest, xmm9 src; ss src1 is xmm9.
EXT = {'vrcpps': [196, 65, 120, 83, 193], 'vrsqrtps': [196, 65, 120, 82, 193],
       'vrcpss': [196, 65, 50, 83, 194], 'vrsqrtss': [196, 65, 50, 82, 194]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= lane << (32 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1 if op.endswith("ps") else 2))
                    if op.endswith("ss"):
                        self.assertEqual(row.target, 1)
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a), (op, ("x", 8)))
                    self.assertEqual(row.b, ("x", 9 if op.endswith("ps") else 10))
                    if op.endswith("ss"):
                        self.assertEqual(row.target, 9)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Packed forms reserve VEX.vvvv (must be 1111b): #UD.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 240, 83, 193])
                # L=1 (256-bit) packed form is not this decode.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 252, 83, 193])

    def test_execute(self):
        src = pack32([f32(v) for v in (1.0, 4.0, 0.25, 16.0)])
        expected_ps = {
            "vrcpps": pack32([f32(v) for v in (1.0, 0.25, 4.0, 0.0625)]),
            "vrsqrtps": pack32([f32(v) for v in (1.0, 0.5, 2.0, 0.25)]),
        }
        sentinel = pack32([0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, raw in CASES.items():
                    if op.endswith("ps"):
                        m = run(mod, raw, {0: (1 << 128) - 1, 1: src})
                        self.assertEqual(m.xmm[0], expected_ps[op], op)
                        m = run(mod, raw[:-1] + [0], {0: (1 << 128) - 1},
                                {0: 0x1000}, {0x1000: src})
                        self.assertEqual(m.xmm[0], expected_ps[op], op + " mem")
                        m = run(mod, EXT[op], {9: src})
                        self.assertEqual(m.xmm[8], expected_ps[op], op + " ext")
                    else:
                        low = f32(0.25) if op == "vrcpss" else f32(0.5)
                        want = (sentinel & ~0xFFFFFFFF) | low
                        m = run(mod, raw, {0: (1 << 128) - 1, 1: sentinel,
                                           2: f32(4.0)})
                        self.assertEqual(m.xmm[0], want, op)
                        m = run(mod, raw[:-1] + [0], {1: sentinel},
                                {0: 0x1000}, {0x1000: f32(4.0)})
                        self.assertEqual(m.xmm[0], want, op + " mem")
                        m = run(mod, EXT[op], {9: sentinel, 10: f32(4.0)})
                        self.assertEqual(m.xmm[8], want, op + " ext")
                # Special values: rcp(+0)=+inf, rsqrt(-1)=indefinite QNaN.
                m = run(mod, CASES["vrcpps"], {1: 0})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7F800000)
                m = run(mod, CASES["vrsqrtps"], {1: f32(-1.0)})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFC00000)

if __name__ == "__main__":
    unittest.main()
