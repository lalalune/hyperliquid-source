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


# vpabsd xmm1, xmm3 (two-operand; VEX.vvvv reserved 1111b)
CASE = [0xC4, 0xE2, 0x79, 0x1E, 0xCB]


def packd(dwords):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(dwords))


S1 = packd([0xFFFFFFFF, 0x80000000, 0x80000001, 5])
EXPECT = packd([1, 0x80000000, 0x7FFFFFFF, 5])
S2 = packd([0, 0x7FFFFFFF, 0xFFFFFFFE, 0x80000002])
EXPECT2 = packd([0, 0x7FFFFFFF, 2, 0x7FFFFFFE])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vpabsd", ("x", 1), ("x", 3), None, 5))
                # W=1 is ignored (WIG): same decode
                row = dec(mod, [0xC4, 0xE2, 0xF9, 0x1E, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpabsd", ("x", 1), ("x", 3), None))
                # vpabsd xmm9, xmm11
                row = dec(mod, [0xC4, 0x42, 0x79, 0x1E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vpabsd xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x1E, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vpabsd", ("x", 1), "m", 16, None, 6))
                # vpabsd xmm1, [rax-16]
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x1E, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none/F3/F2, m-mmmm
                # 0F/0F3A/none, opcode 1C vpabsb and
                # 1D vpabsw, reserved VEX.vvvv not
                # 1111b, legacy 66/F3 prefix or REX
                # before VEX, 2-byte VEX, and the
                # EVEX form are rejected.
                for raw in ([0xC4, 0xE2, 0x7D, 0x1E, 0xCB],
                            [0xC4, 0xE2, 0x78, 0x1E, 0xCB],
                            [0xC4, 0xE2, 0x7A, 0x1E, 0xCB],
                            [0xC4, 0xE2, 0x7B, 0x1E, 0xCB],
                            [0xC4, 0xE1, 0x79, 0x1E, 0xCB],
                            [0xC4, 0xE3, 0x79, 0x1E, 0xCB],
                            [0xC4, 0xE0, 0x79, 0x1E, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x1C, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x1D, 0xCB],
                            [0xC4, 0xE2, 0x71, 0x1E, 0xCB],
                            [0xC4, 0xE2, 0x01, 0x1E, 0xCB],
                            [0x66, 0xC4, 0xE2, 0x79, 0x1E, 0xCB],
                            [0xF3, 0xC4, 0xE2, 0x79, 0x1E, 0xCB],
                            [0x48, 0xC4, 0xE2, 0x79, 0x1E, 0xCB],
                            [0xC5, 0xF9, 0x1E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x1E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: -1 -> 1,
                # INT_MIN -> 0x80000000 (wraps),
                # INT_MIN+1 -> 0x7fffffff, 5 -> 5.
                m = run(mod, CASE, {1: S2, 3: S1})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[3], S1)
            with self.subTest(mod=mod.__name__, op="reg2"):
                m = run(mod, CASE, {3: S2})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE2, 0xF9, 0x1E, 0xCB], {3: S1})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x79, 0x1E, 0xCB], {11: S1})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x1E, 0x48, 0x10],
                        {}, {0: 0x1000}, {0x1010: S1})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x1E, 0x48, 0xF0],
                        {}, {0: 0x1000}, {0x0FF0: S1})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpabsd xmm3, xmm3
                m = run(mod, [0xC4, 0xE2, 0x79, 0x1E, 0xDB], {3: S1})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()
