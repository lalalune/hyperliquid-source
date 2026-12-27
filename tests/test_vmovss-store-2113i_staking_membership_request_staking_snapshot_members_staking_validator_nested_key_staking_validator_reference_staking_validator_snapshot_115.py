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


# vmovss xmm3, xmm0, xmm1 store form (VEX.vvvv field 1111,
# merge source xmm0; canonical 2-byte VEX, opcode 11)
CASE = [0xC5, 0xFA, 0x11, 0xCB]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Register form: dest low dword is the source (ModRM reg)
# low dword bit-exact and dest bits 127:32 come from the
# merge source (VEX.vvvv), not from the old dest.  Old dest
# upper is a sentinel, source upper and merge low are
# garbage; none may appear in the result (native vector).
UPPER = [0x01010101, 0x02020202, 0x03030303]
SENTINEL = pack32([0x11111111, 0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5])
GARBAGE = [0xDEADBEEF, 0xDEADBEEF, 0xDEADBEEF]


def merge(low):
    return pack32([low] + UPPER)


def src(low):
    return pack32([low] + GARBAGE)


def expect(low):
    return pack32([low] + UPPER)


MERGE, SRC, EXPECT = merge(0x22222222), src(0x3FC00000), expect(0x3FC00000)
# Low dwords copied bit-exact (native vectors): an sNaN is
# NOT quieted, qNaN and negative NaN payloads are kept,
# signed zero, denormal, infinity and max finite unchanged.
VECTORS = [0x3FC00000, 0x7F800001, 0xFFC00001, 0xFF800002,
           0x80000000, 0x00000000, 0x00000001, 0x7F800000,
           0x7F7FFFFF]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovssstore", ("x", 3), ("x", 1), 0, 4))
                # Other VEX.vvvv merge source xmm2 is valid
                # in the register form (native).
                row = dec(mod, [0xC5, 0xEA, 0x11, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 3), ("x", 1), 2))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x7A, 0x11, 0xCB],
                            [0xC4, 0xE1, 0xFA, 0x11, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vmovssstore", ("x", 3), ("x", 1), 0, 5))
                # vmovss xmm11, xmm10, xmm9 store form
                # (C4, VEX.R source, VEX.B dest)
                row = dec(mod, [0xC4, 0x41, 0x2A, 0x11, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                # Memory form: VEX.vvvv must be 1111,
                # cc None: vmovss [rax+16], xmm1 and
                # [rax-16] (disp8 unscaled), C4 W=0/W=1.
                row = dec(mod, [0xC5, 0xFA, 0x11, 0x48, 0x10])
                self.assertEqual((row.op, row.a[0], row.a[4],
                                  row.b, row.cc, row.size),
                                 ("vmovssstore", "m", 16, ("x", 1), None, 5))
                row = dec(mod, [0xC5, 0xFA, 0x11, 0x48, 0xF0])
                self.assertEqual((row.a[0], row.a[4], row.cc),
                                 ("m", -16, None))
                for raw in ([0xC4, 0xE1, 0x7A, 0x11, 0x48, 0x10],
                            [0xC4, 0xE1, 0xFA, 0x11, 0x48, 0x10]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a[0], row.b,
                                      row.cc, row.size),
                                     ("vmovssstore", "m", ("x", 1), None, 6))
                # L=1, pp=none vmovups / 66 vmovupd / F2
                # vmovsd (C5 and C4), m-mmmm 0F38/0F3A/none,
                # opcode 10 vmovss load form (register and
                # memory), opcode 29, a memory destination
                # with VEX.vvvv other than 1111 (C5 and C4,
                # #UD on the CPU), legacy 66/F3 prefix or
                # REX before VEX, and the separate EVEX
                # form are rejected.
                for raw in ([0xC5, 0xFE, 0x11, 0xCB],
                            [0xC5, 0xF8, 0x11, 0xCB],
                            [0xC5, 0xF9, 0x11, 0xCB],
                            [0xC5, 0xFB, 0x11, 0xCB],
                            [0xC4, 0xE1, 0x7E, 0x11, 0xCB],
                            [0xC4, 0xE1, 0x78, 0x11, 0xCB],
                            [0xC4, 0xE1, 0x79, 0x11, 0xCB],
                            [0xC4, 0xE1, 0x7B, 0x11, 0xCB],
                            [0xC4, 0xE2, 0x7A, 0x11, 0xCB],
                            [0xC4, 0xE3, 0x7A, 0x11, 0xCB],
                            [0xC4, 0xE0, 0x7A, 0x11, 0xCB],
                            [0xC5, 0xFA, 0x10, 0xCB],
                            [0xC5, 0xFA, 0x10, 0x48, 0x10],
                            [0xC5, 0xFA, 0x29, 0xCB],
                            [0xC5, 0xEA, 0x11, 0x48, 0x10],
                            [0xC4, 0xE1, 0x6A, 0x11, 0x48, 0x10],
                            [0x66, 0xC5, 0xFA, 0x11, 0xCB],
                            [0xF3, 0xC5, 0xFA, 0x11, 0xCB],
                            [0x48, 0xC5, 0xFA, 0x11, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x09, 0x11, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Old dest upper sentinel must be replaced
                # by merge source (xmm0) upper; source
                # upper garbage and merge low are ignored.
                m = run(mod, CASE, {0: MERGE, 1: SRC, 3: SENTINEL})
                self.assertEqual(m.xmm[3], EXPECT)
                self.assertEqual(m.xmm[0], MERGE)
                self.assertEqual(m.xmm[1], SRC)
            for low in VECTORS:
                with self.subTest(mod=mod.__name__, op="vector",
                                  low=hex(low)):
                    m = run(mod, CASE, {0: MERGE, 1: src(low),
                                        3: SENTINEL})
                    self.assertEqual(m.xmm[3], expect(low))
            with self.subTest(mod=mod.__name__, op="vvvv-xmm2"):
                # Merge upper from xmm2, not old dest
                # (native vector).
                m = run(mod, [0xC5, 0xEA, 0x11, 0xCB],
                        {1: src(0x7F800001), 2: MERGE, 3: SENTINEL})
                self.assertEqual(m.xmm[3], expect(0x7F800001))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xFA, 0x11, 0xCB],
                        {0: MERGE, 1: SRC, 3: SENTINEL})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2A, 0x11, 0xCB],
                        {9: SRC, 10: MERGE, 11: SENTINEL})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Only 4 bytes written (sNaN payload
                # bit-exact); neighbouring bytes keep
                # their 0xFF sentinel (native guard page).
                m = run(mod, [0xC5, 0xFA, 0x11, 0x48, 0x10],
                        {1: src(0x7F800001)}, {0: 0x1000},
                        {0x1010: pack32([0xFFFFFFFF] * 4)})
                self.assertEqual(m.memory.bytes_at(0x1010, 16),
                                 bytes.fromhex("0100807f") + b"\xff" * 12)
                self.assertEqual(m.xmm[1], src(0x7F800001))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xFA, 0x11, 0x48, 0xF0],
                        {1: SRC}, {0: 0x1000},
                        {0x0FF0: pack32([0xFFFFFFFF] * 4)})
                self.assertEqual(m.memory.bytes_at(0x0FF0, 8),
                                 bytes.fromhex("0000c03f") + b"\xff" * 4)
            with self.subTest(mod=mod.__name__, op="alias-src"):
                # Dest xmm1, merge xmm2, source xmm1:
                # c5 ea 11 c9
                m = run(mod, [0xC5, 0xEA, 0x11, 0xC9],
                        {1: SRC, 2: MERGE})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-merge"):
                # Dest xmm2, merge xmm2, source xmm1:
                # c5 ea 11 ca
                m = run(mod, [0xC5, 0xEA, 0x11, 0xCA],
                        {1: SRC, 2: MERGE})
                self.assertEqual(m.xmm[2], EXPECT)


if __name__ == "__main__":
    unittest.main()
