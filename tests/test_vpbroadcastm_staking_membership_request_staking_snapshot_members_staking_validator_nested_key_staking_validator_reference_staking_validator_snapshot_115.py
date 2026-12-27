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
    machine.k = [0xFF] * 8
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


# vpbroadcastmw2d xmm1, k2 / vpbroadcastmb2q xmm1, k2
CASES = {"vpbroadcastmw2d": [0x62, 0xF2, 0x7E, 0x08, 0x3A, 0xCA],
         "vpbroadcastmb2q": [0x62, 0xF2, 0xFE, 0x08, 0x2A, 0xCA]}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("k", 2), 0))
            with self.subTest(mod=mod.__name__):
                # xmm9/k2, xmm15/k7 (EVEX.R cleared)
                row = dec(mod, [0x62, 0x72, 0x7E, 0x08, 0x3A, 0xCA])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpbroadcastmw2d", ("x", 9), ("k", 2)))
                row = dec(mod, [0x62, 0x72, 0xFE, 0x08, 0x2A, 0xFF])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpbroadcastmb2q", ("x", 15), ("k", 7)))
                # writemask, 256-bit, broadcast, zeroing,
                # wrong pp (F3), U=0, vvvv used, wrong mm,
                # X cleared, B cleared, dest past xmm15
                # (R' cleared), W/opcode mismatch both
                # ways, memory source (mod != 3).
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x28, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x48, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x88, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7A, 0x08, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x6E, 0x08, 0x3A, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x3A, 0xCA],
                            [0x62, 0xB2, 0x7E, 0x08, 0x3A, 0xCA],
                            [0x62, 0xD2, 0x7E, 0x08, 0x3A, 0xCA],
                            [0x62, 0xE2, 0x7E, 0x08, 0x3A, 0xC2],
                            [0x62, 0xF2, 0xFE, 0x08, 0x3A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x2A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x3A, 0x4A, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ/VL vectors: k2 preset
            # by run() to 0xFF, then set explicitly via
            # a first broadcast is not possible, so use
            # run() k preset: patch after construction
            # is done inside run via xmm only; instead
            # rely on k=[0xFF]*8 preset here and the
            # explicit-k cases below through step().
            with self.subTest(mod=mod.__name__, op="mw2d-ff"):
                m = run(mod, CASES["vpbroadcastmw2d"], {1: 0})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0xFF, 0xFF, 0xFF, 0xFF]))
            with self.subTest(mod=mod.__name__, op="mb2q-ff"):
                m = run(mod, CASES["vpbroadcastmb2q"], {1: 0})
                self.assertEqual(m.xmm[1], pack(64, [0xFF, 0xFF]))
            for kval, mw, mb in ((0xA5A5, 0xA5A5, 0xA5),
                                 (0x1234, 0x1234, 0x34),
                                 (0, 0, 0),
                                 (0x1FFFF, 0xFFFF, 0xFF)):
                m = run(mod, CASES["vpbroadcastmw2d"], {1: 0})
                m.k[2] = kval
                m.step(dec(mod, CASES["vpbroadcastmw2d"]))
                self.assertEqual(m.xmm[1], pack(32, [mw] * 4))
                m.step(dec(mod, CASES["vpbroadcastmb2q"]))
                self.assertEqual(m.xmm[1], pack(64, [mb] * 2))

if __name__ == "__main__":
    unittest.main()
