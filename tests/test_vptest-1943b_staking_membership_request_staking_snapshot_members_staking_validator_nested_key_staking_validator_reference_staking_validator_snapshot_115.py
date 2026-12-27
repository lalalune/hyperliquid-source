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


# vptest xmm1, xmm3
CASE = [0xC4, 0xE2, 0x79, 0x17, 0xCB]
MASK128 = (1 << 128) - 1


def flags(m):
    return (m.zf, m.cf, m.of, m.sf, m.af, m.pf)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vptest", ("x", 1), ("x", 3), None, 5))
                # W=1 is ignored (WIG): same decode
                row = dec(mod, [0xC4, 0xE2, 0xF9, 0x17, 0xCB])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vptest", ("x", 1), ("x", 3)))
                # vptest xmm9, xmm11
                row = dec(mod, [0xC4, 0x42, 0x79, 0x17, 0xCB])
                self.assertEqual((row.a, row.b), (("x", 9), ("x", 11)))
                # vptest xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x17, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.size),
                                 ("vptest", ("x", 1), "m", 16, 6))
                # vptest xmm1, [rax-16]
                row = dec(mod, [0xC4, 0xE2, 0x79, 0x17, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp none/F3/F2, m-mmmm
                # 0F/0F3A/none, VEX.vvvv != 1111b
                # (reserved), legacy 66/F3 prefix or REX
                # before VEX, 2-byte VEX, and the
                # nonexistent EVEX form are rejected.
                for raw in ([0xC4, 0xE2, 0x7D, 0x17, 0xCB],
                            [0xC4, 0xE2, 0x78, 0x17, 0xCB],
                            [0xC4, 0xE2, 0x7A, 0x17, 0xCB],
                            [0xC4, 0xE2, 0x7B, 0x17, 0xCB],
                            [0xC4, 0xE1, 0x79, 0x17, 0xCB],
                            [0xC4, 0xE3, 0x79, 0x17, 0xCB],
                            [0xC4, 0xE0, 0x79, 0x17, 0xCB],
                            [0xC4, 0xE2, 0x71, 0x17, 0xCB],
                            [0xC4, 0xE2, 0x39, 0x17, 0xCB],
                            [0x66, 0xC4, 0xE2, 0x79, 0x17, 0xCB],
                            [0xF3, 0xC4, 0xE2, 0x79, 0x17, 0xCB],
                            [0x48, 0xC4, 0xE2, 0x79, 0x17, 0xCB],
                            [0xC5, 0xF9, 0x17, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x17, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors, all ZF/CF combinations;
            # OF/SF/AF/PF always cleared, operands
            # unchanged.  Flags start set in run()
            # harness defaults are False, so set them
            # via a first check on cleared flags in
            # each case by preset below.
            cases = [
                # ZF=1 CF=0: disjoint, second has bits
                # outside first
                (0xF0F0F0F0F0F0F0F0,
                 0x0F0F0F0F0F0F0F0F | (0xFFFFFFFFFFFFFFFF << 64),
                 (True, False)),
                # ZF=0 CF=1: second subset of first
                (MASK128, 0x0F0F0F0F0F0F0F0F, (False, True)),
                # ZF=1 CF=1: second is zero
                ((0x5678 << 64) | 0x1234, 0, (True, True)),
                # ZF=0 CF=0: overlap plus outside bits
                (0xF0, 0xFF, (False, False)),
                # ZF=0 CF=1: equal operands
                ((0xBB << 64) | 0xAA, (0xBB << 64) | 0xAA,
                 (False, True)),
            ]
            for first, second, (zf, cf) in cases:
                with self.subTest(mod=mod.__name__, zf=zf, cf=cf):
                    m = run(mod, CASE, {1: first, 3: second})
                    self.assertEqual(flags(m),
                                     (zf, cf, False, False, False, False))
                    self.assertEqual(m.xmm[1], first)
                    self.assertEqual(m.xmm[3], second)
            with self.subTest(mod=mod.__name__, op="preset-flags"):
                # OF/SF/AF/PF preset then cleared: run
                # twice, second run starts from flags
                # the harness sets False, so instead
                # verify via direct step on a machine
                # with preset flags.
                m = run(mod, CASE, {1: MASK128, 3: 1})
                m.of = m.sf = m.af = m.pf = True
                m.step(dec(mod, CASE))
                self.assertEqual(flags(m),
                                 (False, True, False, False, False, False))
            with self.subTest(mod=mod.__name__, op="w1"):
                m = run(mod, [0xC4, 0xE2, 0xF9, 0x17, 0xCB],
                        {1: 0xF0, 3: 0xFF})
                self.assertEqual(flags(m)[:2], (False, False))
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x42, 0x79, 0x17, 0xCB],
                        {9: MASK128, 11: 0x0F})
                self.assertEqual(flags(m)[:2], (False, True))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x17, 0x48, 0x10],
                        {1: 0xF0}, {0: 0x1000}, {0x1010: 0xFF})
                self.assertEqual(flags(m)[:2], (False, False))
                self.assertEqual(m.xmm[1], 0xF0)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE2, 0x79, 0x17, 0x48, 0xF0],
                        {1: MASK128}, {0: 0x1000}, {0x0FF0: 0})
                self.assertEqual(flags(m)[:2], (True, True))
            with self.subTest(mod=mod.__name__, op="same-reg"):
                # vptest xmm1, xmm1
                m = run(mod, [0xC4, 0xE2, 0x79, 0x17, 0xC9],
                        {1: 0xAA})
                self.assertEqual(flags(m)[:2], (False, True))
                self.assertEqual(m.xmm[1], 0xAA)


if __name__ == "__main__":
    unittest.main()
