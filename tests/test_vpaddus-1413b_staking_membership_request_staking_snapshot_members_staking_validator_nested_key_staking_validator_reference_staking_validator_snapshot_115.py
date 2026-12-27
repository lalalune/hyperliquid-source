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


# vpaddusb/vpaddusw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpaddusb": [0x62, 0xF1, 0x6D, 0x0B, 0xDC, 0xCB],
         "vpaddusbz": [0x62, 0xF1, 0x6D, 0x8B, 0xDC, 0xCB],
         "vpaddusw": [0x62, 0xF1, 0x6D, 0x0B, 0xDD, 0xCB],
         "vpadduswz": [0x62, 0xF1, 0x6D, 0x8B, 0xDD, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native-verified saturating vectors.
B_OLD = pack(8, [0xA0 + i for i in range(16)])
B_SRC1 = pack(8, [200, 255, 0, 1, 128, 100, 254, 10,
                  255, 255, 1, 0, 200, 60, 90, 255])
B_SRC2 = pack(8, [100, 1, 0, 255, 128, 200, 2, 20,
                  1, 255, 254, 0, 100, 60, 90, 0])
B_FULL = pack(8, [255, 255, 0, 255, 255, 255, 255, 30,
                  255, 255, 255, 0, 255, 120, 180, 255])
B_MERGE = pack(8, [160, 255, 162, 255, 255, 165, 255, 167,
                   168, 255, 170, 0, 255, 173, 180, 175])
B_ZERO = pack(8, [0, 255, 0, 255, 255, 0, 255, 0,
                  0, 255, 0, 0, 255, 0, 180, 0])
W_OLD = pack(16, [0xA0 + i for i in range(8)])
W_SRC1 = pack(16, [60000, 65535, 0, 1, 32768, 40000, 65534, 100])
W_SRC2 = pack(16, [10000, 1, 0, 65535, 32768, 40000, 2, 200])
W_FULL = pack(16, [65535, 65535, 0, 65535,
                   65535, 65535, 65535, 300])
W_MERGE = pack(16, [160, 65535, 162, 65535,
                    65535, 165, 65535, 167])
W_ZERO = pack(16, [0, 65535, 0, 65535, 65535, 0, 65535, 0])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDD, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddusw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDC, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpaddusb", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, W=1,
                # wrong pp, U=0, wrong mm (0F38,
                # 0F3A, none), wrong opcode
                # (DB/DE), dest above xmm15 (R'
                # cleared), second source above
                # xmm15 (X cleared).
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0xDD, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0xDC, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xDB, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xDE, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0xDC, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0xDD, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="byte-merging"):
                m = run(mod, CASES["vpaddusb"],
                        {1: B_OLD, 2: B_SRC1, 3: B_SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], B_MERGE)
            with self.subTest(mod=mod.__name__, op="byte-zeroing"):
                m = run(mod, CASES["vpaddusbz"],
                        {1: B_OLD, 2: B_SRC1, 3: B_SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[1], B_ZERO)
            with self.subTest(mod=mod.__name__, op="byte-full"):
                m = run(mod, CASES["vpaddusb"],
                        {1: B_OLD, 2: B_SRC1, 3: B_SRC2}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], B_FULL)
            with self.subTest(mod=mod.__name__, op="word-merging"):
                m = run(mod, CASES["vpaddusw"],
                        {1: W_OLD, 2: W_SRC1, 3: W_SRC2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], W_MERGE)
            with self.subTest(mod=mod.__name__, op="word-zeroing"):
                m = run(mod, CASES["vpadduswz"],
                        {1: W_OLD, 2: W_SRC1, 3: W_SRC2}, k={3: 0x5A})
                self.assertEqual(m.xmm[1], W_ZERO)
            with self.subTest(mod=mod.__name__, op="word-full"):
                m = run(mod, CASES["vpaddusw"],
                        {1: W_OLD, 2: W_SRC1, 3: W_SRC2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], W_FULL)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0xDD, 0x48, 0x01],
                        {1: W_OLD, 2: W_SRC1}, {0: 0x1000},
                        {0x1010: W_SRC2}, k={7: 0x5A})
                self.assertEqual(m.xmm[1], W_ZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0xDC, 0x48, 0xFF],
                        {1: B_OLD, 2: B_SRC1}, {0: 0x1000},
                        {0x0FF0: B_SRC2}, k={1: 0xFFFF})
                self.assertEqual(m.xmm[1], B_FULL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDC, 0xDB],
                        {2: B_SRC1, 3: B_SRC2}, k={3: 0x5A5A})
                self.assertEqual(m.xmm[3], pack(8, [
                    B_SRC2 & 0xFF, 255, B_SRC2 >> 16 & 0xFF, 255,
                    255, B_SRC2 >> 40 & 0xFF, 255,
                    B_SRC2 >> 56 & 0xFF, B_SRC2 >> 64 & 0xFF, 255,
                    B_SRC2 >> 80 & 0xFF, 0, 255,
                    B_SRC2 >> 104 & 0xFF, 180, B_SRC2 >> 120 & 0xFF]))
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0xDD, 0xD3],
                        {2: W_SRC1, 3: W_SRC2}, k={3: 0x5A})
                self.assertEqual(m.xmm[2], pack(16, [
                    W_SRC1 & 0xFFFF, 65535, W_SRC1 >> 32 & 0xFFFF,
                    65535, 65535, W_SRC1 >> 80 & 0xFFFF, 65535,
                    W_SRC1 >> 112 & 0xFFFF]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpaddusb"],
                        {1: B_OLD, 2: B_SRC1, 3: B_SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], B_OLD)
                m = run(mod, CASES["vpadduswz"],
                        {1: W_OLD, 2: W_SRC1, 3: W_SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
