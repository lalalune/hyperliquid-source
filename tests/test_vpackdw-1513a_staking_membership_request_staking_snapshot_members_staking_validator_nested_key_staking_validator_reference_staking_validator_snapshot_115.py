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


# vpackssdw xmm1{k3}, xmm2, xmm3 / {z}; vpackusdw same shape
CASES = {"vpackssdw": [0x62, 0xF1, 0x6D, 0x0B, 0x6B, 0xCB],
         "vpackssdwz": [0x62, 0xF1, 0x6D, 0x8B, 0x6B, 0xCB],
         "vpackusdw": [0x62, 0xF2, 0x6D, 0x0B, 0x2B, 0xCB],
         "vpackusdwz": [0x62, 0xF2, 0x6D, 0x8B, 0x2B, 0xCB]}


def packw(lanes):
    return sum((v & 0xFFFF) << (16 * i)
               for i, v in enumerate(lanes))


def packd(lanes):
    return sum((v & 0xFFFFFFFF) << (32 * i)
               for i, v in enumerate(lanes))


OLD = packw([0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7])
S1 = packd([40000, -40000, 100, -100])
S2 = packd([32767, 32768, -32768, -32769])
U1 = packd([-1, 70000, 65535, 65536])
U2 = packd([0, 100, -100, 200000])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name.rstrip("z"))
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x2B, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpackusdw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0x6B, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpackssdw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared (source1
                # xmm18), wrong pp (none, F3, F2),
                # U=0, wrong mm for each opcode
                # (0F38/0F3A/none for 6B, 0F/0F3A/
                # none for 2B), wrong opcode, W=1,
                # dest above xmm15 (R' cleared),
                # source2 above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x6B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x2B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x2B, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x2B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x2B, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0x6B, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0x6B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native-verified vectors (mask 0x5A,
            # old words a0..a7).
            with self.subTest(mod=mod.__name__, op="ssdw-merge"):
                m = run(mod, CASES["vpackssdw"], {1: OLD, 2: S1, 3: S2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], packw([0xA0, 0x8000, 0xA2, 0xFF9C,
                                                  0x7FFF, 0xA5, 0x8000, 0xA7]))
            with self.subTest(mod=mod.__name__, op="ssdw-zero"):
                m = run(mod, CASES["vpackssdwz"], {1: OLD, 2: S1, 3: S2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], packw([0, 0x8000, 0, 0xFF9C,
                                                  0x7FFF, 0, 0x8000, 0]))
            with self.subTest(mod=mod.__name__, op="ssdw-full"):
                m = run(mod, CASES["vpackssdw"], {1: OLD, 2: S1, 3: S2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], packw([0x7FFF, 0x8000, 0x64, 0xFF9C,
                                                  0x7FFF, 0x7FFF, 0x8000, 0x8000]))
            with self.subTest(mod=mod.__name__, op="usdw-merge"):
                m = run(mod, CASES["vpackusdw"], {1: OLD, 2: U1, 3: U2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], packw([0xA0, 0xFFFF, 0xA2, 0xFFFF,
                                                  0, 0xA5, 0, 0xA7]))
            with self.subTest(mod=mod.__name__, op="usdw-zero"):
                m = run(mod, CASES["vpackusdwz"], {1: OLD, 2: U1, 3: U2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], packw([0, 0xFFFF, 0, 0xFFFF,
                                                  0, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="usdw-full"):
                m = run(mod, CASES["vpackusdw"], {1: OLD, 2: U1, 3: U2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], packw([0, 0xFFFF, 0xFFFF, 0xFFFF,
                                                  0, 0x64, 0, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="mem-ssdw-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0F, 0x6B, 0x48, 0x01],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2}, k={7: 0xFF})
                self.assertEqual(m.xmm[1], packw([0x7FFF, 0x8000, 0x64, 0xFF9C,
                                                  0x7FFF, 0x7FFF, 0x8000, 0x8000]))
            with self.subTest(mod=mod.__name__, op="mem-usdw-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x2B, 0x48, 0x01],
                        {1: OLD, 2: U1}, {0: 0x1000}, {0x1010: U2}, k={7: 0x5A})
                self.assertEqual(m.xmm[1], packw([0, 0xFFFF, 0, 0xFFFF,
                                                  0, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0x6B, 0x48, 0xFF],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2}, k={1: 0xFF})
                self.assertEqual(m.xmm[1], packw([0x7FFF, 0x8000, 0x64, 0xFF9C,
                                                  0x7FFF, 0x7FFF, 0x8000, 0x8000]))
            with self.subTest(mod=mod.__name__, op="alias-source1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x6B, 0xD3],
                        {2: S1, 3: S2}, k={3: 0x5A})
                self.assertEqual(m.xmm[2], packw([0x9C40, 0x8000, 0x63C0, 0xFF9C,
                                                  0x7FFF, 0, 0x8000, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="alias-source2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x6B, 0xDB],
                        {2: S1, 3: S2}, k={3: 0x5A})
                self.assertEqual(m.xmm[3], packw([0x7FFF, 0x8000, 0x8000, 0xFF9C,
                                                  0x7FFF, 0xFFFF, 0x8000, 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpackssdw"], {1: OLD, 2: S1, 3: S2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vpackusdwz"], {1: OLD, 2: U1, 3: U2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
