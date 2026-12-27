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


# vpmovsxdq xmm1, xmm2
CASE = [0xC4, 0xE2, 0x79, 0x25, 0xCA]


def packq(qwords):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(qwords))


# Low 2 source dwords 80000001 7ffffffe with
# junk in the high 64 bits, which must be ignored.
SRC = 0x11223344556677887FFFFFFE80000001
EXPECT = packq([0xFFFFFFFF80000001,
                0x000000007FFFFFFE])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vpmovsxdq", ("x", 1), ("x", 2),
                                  None, 8, 5))
                # W=1 executes identically natively
                row = dec(mod, [0xC4, 0xE2, 0xF9, 0x25, 0xCA])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsxdq", ("x", 1), ("x", 2)))
                # vpmovsxdq xmm9, xmm10
                row = dec(mod, [0xC4, 0x42, 0x79, 0x25, 0xCA])
                self.assertEqual((row.a, row.b),
                                 (("x", 9), ("x", 10)))
                # vpmovsxdq xmm1, [rax+16] (disp8 unscaled,
                # 8-byte memory source)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x25, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.width, row.size),
                                 ("vpmovsxdq", ("x", 1), "m", 16, 8, 6))
                # vpmovsxdq xmm1, [rax-16]
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x25, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none/F3/F2, m-mmmm
                # 0F/0F3A/none, # opcode 24 vpmovsxwq,
                # VEX.vvvv != 1111 (native #UD), legacy
                # 66/F3 prefix or REX before VEX, 2-byte
                # VEX, and the EVEX xmm/zmm forms are
                # rejected.
                for raw in ([0xC4, 0xE2, 0x7D, 0x25, 0xCA],
                            [0xC4, 0xE2, 0x78, 0x25, 0xCA],
                            [0xC4, 0xE2, 0x7A, 0x25, 0xCA],
                            [0xC4, 0xE2, 0x7B, 0x25, 0xCA],
                            [0xC4, 0xE1, 0x79, 0x25, 0xCA],
                            [0xC4, 0xE3, 0x79, 0x25, 0xCA],
                            [0xC4, 0xE0, 0x79, 0x25, 0xCA],
                            [0xC4, 0xE2, 0x79, 0x24, 0xCA],
                            [0xC4, 0xE2, 0x71, 0x25, 0xCA],
                            [0x66, 0xC4, 0xE2, 0x79, 0x25, 0xCA],
                            [0xF3, 0xC4, 0xE2, 0x79, 0x25, 0xCA],
                            [0x48, 0xC4, 0xE2, 0x79, 0x25, 0xCA],
                            [0xC5, 0xF9, 0x25, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x25, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x25, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: sign extension of the
                # low 2 dwords, high 64 bits ignored.
                m = run(mod, CASE, {1: 0xFF, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE2, 0xF9, 0x25, 0xCA],
                        {2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x79, 0x25, 0xCA],
                        {10: SRC})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Junk above the 8 source bytes in
                # memory must not affect the result.
                m = run(mod, [0xC4, 0xE2, 0x79, 0x25, 0x48, 0x10],
                        {}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x25, 0x48, 0xF0],
                        {}, {0: 0x1000}, {0x0FF0: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovsxdq xmm2, xmm2
                m = run(mod, [0xC4, 0xE2, 0x79, 0x25, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="extremes"):
                # Dwords 0x80000000 / 0x7fffffff
                # sign-extend to 0xffffffff80000000 /
                # 0x000000007fffffff in every qword.
                m = run(mod, CASE,
                        {2: 0x8000000080000000})
                self.assertEqual(
                    m.xmm[1],
                    packq([0xFFFFFFFF80000000] * 2))
                m = run(mod, CASE,
                        {2: 0x7FFFFFFF7FFFFFFF})
                self.assertEqual(
                    m.xmm[1],
                    packq([0x000000007FFFFFFF] * 2))


if __name__ == "__main__":
    unittest.main()
