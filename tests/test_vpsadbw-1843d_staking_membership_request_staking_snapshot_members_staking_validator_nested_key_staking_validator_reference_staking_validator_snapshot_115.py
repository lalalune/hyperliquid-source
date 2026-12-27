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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vpsadbw xmm1, xmm2, xmm3 (EVEX.128, no writemask exists)
CASES = {"vpsadbw": [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xCB]}


def packb(values):
    return sum((v & 0xFF) << (8 * i)
               for i, v in enumerate(values))


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA000 + i for i in range(8)])
S1 = packb(list(range(16)))
S2 = packb([0] * 8 + [0x00, 0xFF] * 4)
EXPECT = packw([0x001C, 0, 0, 0, 0x03F8, 0, 0, 0])
S3 = packb([255, 0, 128, 10, 20, 30, 40, 50,
            1, 2, 3, 4, 5, 6, 7, 8])
S4 = packb([0, 255, 128, 20, 10, 30, 0, 255,
            8, 7, 6, 5, 4, 3, 2, 1])
EXPECT2 = packw([0x0307, 0, 0, 0, 0x0020, 0, 0, 0])
MAXOUT = packw([0x07F8, 0, 0, 0, 0x07F8, 0, 0, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpsadbw", "m", 16, 2, 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsadbw", "m", -16, 2))
                # Writemask aaa=1..7 and
                # z are #UD for VPSADBW
                # (native SIGILL), as is
                # broadcast b=1 register
                # and memory; also W=1,
                # 256/512-bit, L'L=11,
                # V' cleared, wrong pp,
                # U=0, wrong mm, wrong
                # opcode, dest/source2
                # above xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x0B, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x8B, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x88, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xF6, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x28, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xF6, 0x48, 0x01],
                            [0x62, 0xF1, 0x6D, 0x00, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x69, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xF5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xF7, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xFD, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xF6, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xF6, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors.
            with self.subTest(mod=mod.__name__, op="basic"):
                m = run(mod, CASES["vpsadbw"], {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mixed"):
                m = run(mod, CASES["vpsadbw"], {1: OLD, 2: S3, 3: S4})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="max"):
                m = run(mod, CASES["vpsadbw"],
                        {1: OLD, 2: (1 << 128) - 1, 3: 0})
                self.assertEqual(m.xmm[1], MAXOUT)
            with self.subTest(mod=mod.__name__, op="equal"):
                m = run(mod, CASES["vpsadbw"], {1: OLD, 2: S1, 3: S1})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0x48, 0xFF],
                        {1: OLD, 2: S3}, {0: 0x1000}, {0x0FF0: S4})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xF6, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)

if __name__ == "__main__":
    unittest.main()
