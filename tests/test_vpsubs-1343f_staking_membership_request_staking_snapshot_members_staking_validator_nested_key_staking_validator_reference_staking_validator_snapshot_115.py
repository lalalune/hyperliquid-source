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


# vpsubsb/vpsubsw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpsubsb": [0x62, 0xF1, 0x6D, 0x0B, 0xE8, 0xCB],
         "vpsubsw": [0x62, 0xF1, 0x6D, 0x0B, 0xE9, 0xCB],
         "vpsubsbz": [0x62, 0xF1, 0x6D, 0x8B, 0xE8, 0xCB],
         "vpsubswz": [0x62, 0xF1, 0x6D, 0x8B, 0xE9, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(8, [0xA0 + i for i in range(16)])
# Signed bytes first 100,-100,127,-128,0,50,-50,10,...;
# second -100,100,-1,1,0,-100,100,5,...; saturating
# differences 127,-128,127,-128,0,127,-128,5,15,...
SRC1 = pack(8, [100, 0x9C, 127, 0x80, 0, 50, 0xCE, 10,
                20, 30, 40, 50, 60, 70, 80, 90])
SRC2 = pack(8, [0x9C, 100, 0xFF, 1, 0, 0x9C, 100, 5,
                5, 5, 5, 5, 5, 5, 5, 5])
WOLD = pack(16, [0xA0 + i for i in range(8)])
WSRC1 = pack(16, [30000, 0x8AD0, 32767, 0x8000, 0, 1000,
                  0xFC18, 100])
WSRC2 = pack(16, [0xD8F0, 10000, 0xFFFF, 1, 0, 0x8AD0,
                  30000, 50])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE8, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubsb", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE9, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpsubsw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F38, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xE8, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xE8, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsubsb"):
                m = run(mod, CASES["vpsubsb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5555})
                self.assertEqual(m.xmm[1], pack(8, [
                    0x7F, 0xA1, 0x7F, 0xA3, 0, 0xA5, 0x80, 0xA7,
                    0x0F, 0xA9, 0x23, 0xAB, 0x37, 0xAD, 0x4B, 0xAF]))
            with self.subTest(mod=mod.__name__, op="vpsubsbz"):
                m = run(mod, CASES["vpsubsbz"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0x5555})
                self.assertEqual(m.xmm[1], pack(8, [
                    0x7F, 0, 0x7F, 0, 0, 0, 0x80, 0,
                    0x0F, 0, 0x23, 0, 0x37, 0, 0x4B, 0]))
            with self.subTest(mod=mod.__name__, op="vpsubsw"):
                m = run(mod, CASES["vpsubsw"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(16, [
                    0x7FFF, 0xA1, 0x7FFF, 0xA3, 0, 0xA5, 0x86E8, 0xA7]))
            with self.subTest(mod=mod.__name__, op="vpsubswz"):
                m = run(mod, CASES["vpsubswz"], {1: WOLD, 2: WSRC1, 3: WSRC2},
                        k={3: 0x55})
                self.assertEqual(m.xmm[1], pack(16, [
                    0x7FFF, 0, 0x7FFF, 0, 0, 0, 0x86E8, 0]))
            with self.subTest(mod=mod.__name__, op="mem-b-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xE8, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5555})
                self.assertEqual(m.xmm[1], pack(8, [
                    0x7F, 0, 0x7F, 0, 0, 0, 0x80, 0,
                    0x0F, 0, 0x23, 0, 0x37, 0, 0x4B, 0]))
            with self.subTest(mod=mod.__name__, op="mem-b-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xE8, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], pack(8, [
                    0x7F, 0x80, 0x7F, 0x80, 0, 0x7F, 0x80, 5,
                    0x0F, 0x19, 0x23, 0x2D, 0x37, 0x41, 0x4B, 0x55]))
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE8, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0x5555})
                self.assertEqual(m.xmm[3], pack(8, [
                    0x7F, 100, 0x7F, 1, 0, 0x9C, 0x80, 5,
                    0x0F, 5, 0x23, 5, 0x37, 5, 0x4B, 5]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xE8, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0x5555})
                self.assertEqual(m.xmm[2], pack(8, [
                    0x7F, 0x9C, 0x7F, 0x80, 0, 50, 0x80, 10,
                    0x0F, 30, 0x23, 50, 0x37, 70, 0x4B, 90]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpsubsb"], {1: OLD, 2: SRC1, 3: SRC2},
                        k={3: 0})
                self.assertEqual(m.xmm[1], OLD)


if __name__ == "__main__":
    unittest.main()
