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


# vpaddsb/vpaddsw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpaddsb": [0x62, 0xF1, 0x6D, 0x0B, 0xEC, 0xCB],
         "vpaddsw": [0x62, 0xF1, 0x6D, 0x0B, 0xED, 0xCB],
         "vpaddsbz": [0x62, 0xF1, 0x6D, 0x8B, 0xEC, 0xCB],
         "vpaddswz": [0x62, 0xF1, 0x6D, 0x8B, 0xED, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native vectors (AVX512BW/VL execution):
# byte first/second signed lanes below;
# full-mask saturated bytes
# 7f,80,7f,80,f6,0a,80,7f,80,7f,80,7f,80,f6,f6,0a.
BOLD = pack(8, [0xA0 + i for i in range(16)])
BSRC1 = pack(8, [100, -100, 127, -128, 50, -50, 0, 1,
                 -1, 120, -120, 64, -64, 10, 20, -30])
BSRC2 = pack(8, [50, -50, 1, -1, -60, 60, -128, 127,
                 -127, 20, -20, 64, -64, -20, -30, 40])
BFULL = [0x7F, 0x80, 0x7F, 0x80, 0xF6, 0x0A, 0x80, 0x7F,
         0x80, 0x7F, 0x80, 0x7F, 0x80, 0xF6, 0xF6, 0x0A]
WOLD = pack(16, [0xA0 + i for i in range(8)])
WSRC1 = pack(16, [30000, -30000, 32767, -32768,
                  1000, -1000, 0, 12345])
WSRC2 = pack(16, [10000, -10000, 1, -1,
                  -2000, 2000, -32768, -12345])
WFULL = [0x7FFF, 0x8000, 0x7FFF, 0x8000,
         0xFC18, 0x03E8, 0x8000, 0x0000]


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xED, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddsw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEC, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddsb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, wrong mm (0F3A, 0F38, none),
                # wrong opcode, W=1, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xED, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xEC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xEC, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpaddsb"):
                m = run(mod, CASES["vpaddsb"], {1: BOLD, 2: BSRC1, 3: BSRC2},
                        k={3: 0x55AA})
                self.assertEqual(m.xmm[1], pack(8, [
                    0xA0, 0x80, 0xA2, 0x80, 0xA4, 0x0A, 0xA6, 0x7F,
                    0x80, 0xA9, 0x80, 0xAB, 0x80, 0xAD, 0xF6, 0xAF]))
            with self.subTest(mod=mod.__name__, op="vpaddsbz"):
                m = run(mod, CASES["vpaddsbz"], {1: BOLD, 2: BSRC1, 3: BSRC2},
                        k={3: 0x55AA})
                self.assertEqual(m.xmm[1], pack(8, [
                    0, 0x80, 0, 0x80, 0, 0x0A, 0, 0x7F,
                    0x80, 0, 0x80, 0, 0x80, 0, 0xF6, 0]))
            with self.subTest(mod=mod.__name__, op="vpaddsw"):
                m = run(mod, CASES["vpaddsw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack(16, [
                    0xA0, 0x8000, 0xA2, 0x8000,
                    0xFC18, 0xA5, 0x8000, 0xA7]))
            with self.subTest(mod=mod.__name__, op="vpaddswz"):
                m = run(mod, CASES["vpaddswz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x5A})
                self.assertEqual(m.xmm[1], pack(16, [
                    0, 0x8000, 0, 0x8000, 0xFC18, 0, 0x8000, 0]))
            with self.subTest(mod=mod.__name__, op="vpaddsb-fullmask"):
                m = run(mod, CASES["vpaddsb"],
                        {1: BOLD, 2: BSRC1, 3: BSRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, BFULL))
            with self.subTest(mod=mod.__name__, op="vpaddsw-fullmask"):
                m = run(mod, CASES["vpaddsw"],
                        {1: WOLD, 2: WSRC1, 3: WSRC2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, WFULL))
            with self.subTest(mod=mod.__name__, op="mem-w-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xED, 0x48, 0x01],
                        {1: WOLD, 2: WSRC1}, {0: 0x1000}, {0x1010: WSRC2},
                        k={7: 0x5A})
                self.assertEqual(m.xmm[1], pack(16, [
                    0, 0x8000, 0, 0x8000, 0xFC18, 0, 0x8000, 0]))
            with self.subTest(mod=mod.__name__, op="mem-b-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xEC, 0x48, 0xFF],
                        {1: BOLD, 2: BSRC1}, {0: 0x1000}, {0x0FF0: BSRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, BFULL))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                # dest xmm3 = second source, mask lane0 only:
                # lane0 saturates 100+50 to 0x7f, rest old xmm3.
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEC, 0xDB],
                        {2: BSRC1, 3: BSRC2}, k={3: 0x0001})
                expect = pack(8, [0x7F] + [
                    (BSRC2 >> (8 * i)) & 0xFF for i in range(1, 16)])
                self.assertEqual(m.xmm[3], expect)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xEC, 0xD3],
                        {2: BSRC1, 3: BSRC2}, k={3: 0x0001})
                expect = pack(8, [0x7F] + [
                    (BSRC1 >> (8 * i)) & 0xFF for i in range(1, 16)])
                self.assertEqual(m.xmm[2], expect)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddsb"], {1: BOLD, 2: BSRC1, 3: BSRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], BOLD)


if __name__ == "__main__":
    unittest.main()
