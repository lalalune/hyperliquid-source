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


# vpermilps xmm1{k3}, xmm2, imm8, plain and {z}
CASES = {"vpermilps": [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
         "vpermilpsz": [0x62, 0xF3, 0x7D, 0x8B, 0x04, 0xCA, 0x1B]}


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = packd([0xA0000000, 0xA1111111, 0xA2222222, 0xA3333333])
SRC = packd([0x80000000, 0x81111111, 0x82222222, 0x83333333])
MASK = 0xB4A5
# imm 0x1b reverses dwords; mask bits 0-3 = 1,0,1,0
MERGE = packd([0x83333333, 0xA1111111, 0x81111111, 0xA3333333])
ZERO = packd([0x83333333, 0, 0x81111111, 0])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpermilps")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 2),
                                      0x1B | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x8F, 0x04, 0x48, 0x01, 0x00])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpermilps", "m", 16,
                                  0 | (7 << 8) | (1 << 16), 8))
                row = dec(mod, [0x62, 0xF3, 0x7D, 0x09, 0x04, 0x48, 0xFF, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpermilps", "m", -16, 0xFF | (1 << 8), 8))
                # aaa=0 unmasked (plain and z),
                # W=1, 256-bit, 512-bit,
                # L'L=11, broadcast b=1, V'
                # cleared, EVEX.vvvv != 1111,
                # wrong pp (none, F3, F2), U=0,
                # wrong mm (0F38, 0F, none),
                # wrong opcode (05, 06, ff),
                # dest above xmm15 (R' cleared),
                # source above xmm15 (X cleared).
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x88, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0xFD, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x2B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x4B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x6B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x1B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x03, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x75, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x05, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7C, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7E, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7F, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x79, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF0, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x05, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x0B, 0x06, 0xCA, 0x1B],
                            [0x62, 0xF3, 0x7D, 0x0B, 0xFF, 0xCA, 0x1B],
                            [0x62, 0xE3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B],
                            [0x62, 0xB3, 0x7D, 0x0B, 0x04, 0xCA, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (mask
            # 0xb4a5 in k3 uses dword mask
            # bits 0-3 = 1,0,1,0).
            with self.subTest(mod=mod.__name__, op="merge-1b"):
                m = run(mod, CASES["vpermilps"], {1: OLD, 2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero-1b"):
                m = run(mod, CASES["vpermilpsz"], {1: OLD, 2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="merge-e4-mask2"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xCA, 0xE4],
                        {1: OLD, 2: SRC}, k={3: 2})
                self.assertEqual(m.xmm[1], packd(
                    [0xA0000000, 0x81111111, 0xA2222222, 0xA3333333]))
            with self.subTest(mod=mod.__name__, op="merge-ff-full"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xCA, 0xFF],
                        {1: OLD, 2: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], packd([0x83333333] * 4))
            with self.subTest(mod=mod.__name__, op="zero-00-mask0"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x8B, 0x04, 0xCA, 0x00],
                        {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="merge-mask0"):
                m = run(mod, CASES["vpermilps"], {1: OLD, 2: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mem-k7z-imm00-mask5"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x8F, 0x04, 0x48, 0x01, 0x00],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC}, k={7: 5})
                self.assertEqual(m.xmm[1], packd(
                    [0x80000000, 0, 0x80000000, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp-immff-k1"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x09, 0x04, 0x48, 0xFF, 0xFF],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRC}, k={1: 0xF})
                self.assertEqual(m.xmm[1], packd([0x83333333] * 4))
            with self.subTest(mod=mod.__name__, op="alias-source"):
                m = run(mod, [0x62, 0xF3, 0x7D, 0x0B, 0x04, 0xD2, 0x1B],
                        {2: SRC}, k={3: MASK})
                self.assertEqual(m.xmm[2], packd(
                    [0x83333333, 0x81111111, 0x81111111, 0x83333333]))

if __name__ == "__main__":
    unittest.main()
