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


# vgetexpsd xmm1, xmm2, xmm3 / xmm11, xmm10, xmm9
REG = [0x62, 0xF2, 0xED, 0x08, 0x43, 0xCB]
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x43, 0xD9]
# vgetexpsd xmm1, xmm2, [rcx] / [rcx+8] disp8=1 / [rcx+r8]
MEM = [0x62, 0xF2, 0xED, 0x08, 0x43, 0x09]
MEM8 = [0x62, 0xF2, 0xED, 0x08, 0x43, 0x49, 0x01]
SIB = [0x62, 0xB2, 0xED, 0x08, 0x43, 0x0C, 0x01]

def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

MERGE = bits(111.0) << 64
# Native-verified (src low64 -> result low64)
CASES = [(bits(1.0), bits(0.0)), (bits(2.0), bits(1.0)),
         (bits(0.5), bits(-1.0)), (bits(-8.0), bits(3.0)),
         (bits(0.1), bits(-4.0)), (0, 0xFFF0000000000000),
         (0x8000000000000000, 0xFFF0000000000000),
         (0x7FF0000000000000, 0x7FF0000000000000),
         (0xFFF0000000000000, 0x7FF0000000000000),
         (0x7FF4000000000001, 0x7FFC000000000001),
         (0xFFF8000000001234, 0xFFF8000000001234),
         (1, bits(-1074.0)), (0x000FFFFFFFFFFFFF, bits(-1023.0)),
         (0x0010000000000000, bits(-1022.0)),
         (0x7FEFFFFFFFFFFFFF, bits(1023.0))]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexpsd", ("x", 1), ("x", 3), 2, 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size), (("m", 1, None, 1, 8, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # b=1 mem / z aaa=0 / pp!=66 / m-mmmm!=0F38 /
                # other opcode / legacy / REX / VEX: native #UD.
                # b=1 reg (SAE), aaa=1, L'L=01/10, V'=0, R'=0,
                # X=0 mod=3: native-valid, unmodelled. W=0 is
                # vgetexpss, a different instruction.
                for raw in ([0x62, 0xF2, 0xED, 0x18, 0x43, 0x09],
                            [0x62, 0xF2, 0xED, 0x18, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x28, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x43, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x43, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x43, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x43, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x43, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x43, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x43, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x43, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x43, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x42, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x43, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x43, 0xCB],
                            [0xC4, 0xE2, 0xE9, 0x43, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for src, want in CASES:
                with self.subTest(mod=mod.__name__, src=hex(src)):
                    m = run(mod, REG, {1: (1 << 128) - 1,
                                       2: MERGE | bits(222.0), 3: src})
                    self.assertEqual(m.xmm[1], MERGE | want)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH, {10: MERGE, 9: bits(8.0)})
                self.assertEqual(m.xmm[11], MERGE | bits(3.0))
                m = run(mod, MEM, {2: MERGE}, {1: 0x1000}, {0x1000: bits(4.0)})
                self.assertEqual(m.xmm[1], MERGE | bits(2.0))
                m = run(mod, MEM8, {2: MERGE}, {1: 0x1000},
                        {0x1000: bits(4.0), 0x1008: bits(16.0)})
                self.assertEqual(m.xmm[1], MERGE | bits(4.0))
                # dest aliases merge src (xmm1,xmm1,xmm3) and src2
                m = run(mod, [0x62, 0xF2, 0xF5, 0x08, 0x43, 0xCB],
                        {1: MERGE | bits(9.0), 3: bits(8.0)})
                self.assertEqual(m.xmm[1], MERGE | bits(3.0))
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x43, 0xC9],
                        {1: bits(8.0), 2: MERGE})
                self.assertEqual(m.xmm[1], MERGE | bits(3.0))


if __name__ == "__main__":
    unittest.main()
