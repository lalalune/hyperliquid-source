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


# vpaddq xmm1, xmm2, xmm3 / xmm11, xmm10, xmm9 (EVEX)
REG = [0x62, 0xF1, 0xED, 0x08, 0xD4, 0xCB]
HIGH = [0x62, 0x51, 0xAD, 0x08, 0xD4, 0xD9]
# vpaddq xmm1, xmm2, [rcx] / [rcx+16] disp8=1 / [rcx+r8]
MEM = [0x62, 0xF1, 0xED, 0x08, 0xD4, 0x09]
MEM16 = [0x62, 0xF1, 0xED, 0x08, 0xD4, 0x49, 0x01]
SIB = [0x62, 0xB1, 0xED, 0x08, 0xD4, 0x0C, 0x01]

MASK = (1 << 64) - 1
def pack(lo, hi):
    return (hi & MASK) << 64 | (lo & MASK)

# Native-verified wraparound vectors (src1, src2, result)
CASES = [(pack(MASK, 1 << 63), pack(2, 1 << 63), pack(1, 0)),
         (pack(MASK - 1, 5), pack(MASK - 1, MASK), pack(MASK - 3, 4)),
         (pack(0, 123456789), pack(0, ~123456788), pack(0, 0)),
         (pack(100, 200), pack(3, 4), pack(103, 204))]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, REG)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpaddq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size), (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # b=1 reg / z aaa=0 / pp!=66 / W=0 / m-mmmm!=0F /
                # U=0 / reserved / legacy / REX: native #UD.
                # b=1 mem (broadcast), aaa=1, z+aaa, L'L=01/10,
                # R'=0, V'=0, X=0 mod=3: native-valid, unmodelled.
                # VEX vpaddq / legacy paddq: different instructions.
                for raw in ([0x62, 0xF1, 0xED, 0x18, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x18, 0xD4, 0x09],
                            [0x62, 0xF1, 0xED, 0x88, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x09, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x89, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x28, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xED, 0x48, 0xD4, 0xCB],
                            [0x62, 0xE1, 0xED, 0x08, 0xD4, 0xC3],
                            [0x62, 0xF1, 0xED, 0x00, 0xD4, 0xCB],
                            [0x62, 0xB1, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEC, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xEF, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF1, 0xE9, 0x08, 0xD4, 0xCB],
                            [0x62, 0xF5, 0xED, 0x08, 0xD4, 0xCB],
                            [0x66, 0x62, 0xF1, 0xED, 0x08, 0xD4, 0xCB],
                            [0x48, 0x62, 0xF1, 0xED, 0x08, 0xD4, 0xCB],
                            [0xC5, 0xE9, 0xD4, 0xCB],
                            [0x66, 0x0F, 0xD4, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for src1, src2, want in CASES:
                with self.subTest(mod=mod.__name__, src1=hex(src1)):
                    m = run(mod, REG, {1: (1 << 128) - 1, 2: src1, 3: src2})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="high-mem-alias"):
                m = run(mod, HIGH, {10: pack(7, 8), 9: pack(1, 2)})
                self.assertEqual(m.xmm[11], pack(8, 10))
                m = run(mod, MEM, {2: pack(100, 200)}, {1: 0x1000},
                        {0x1000: pack(1, 2)})
                self.assertEqual(m.xmm[1], pack(101, 202))
                m = run(mod, MEM16, {2: pack(100, 200)}, {1: 0x1000},
                        {0x1000: pack(1, 2), 0x1010: pack(3, 4)})
                self.assertEqual(m.xmm[1], pack(103, 204))
                # dest aliases src1 (xmm1,xmm1,xmm3) and src2
                m = run(mod, [0x62, 0xF1, 0xF5, 0x08, 0xD4, 0xCB],
                        {1: pack(MASK, 5), 3: pack(2, 6)})
                self.assertEqual(m.xmm[1], pack(1, 11))
                m = run(mod, [0x62, 0xF1, 0xED, 0x08, 0xD4, 0xC9],
                        {1: pack(2, 6), 2: pack(MASK, 5)})
                self.assertEqual(m.xmm[1], pack(1, 11))


if __name__ == "__main__":
    unittest.main()
