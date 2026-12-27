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


# vmovdqu8/16 xmm1{k3}, xmm3 and {z} forms
CASES = {"vmovdqu8": [0x62, 0xF1, 0x7F, 0x0B, 0x6F, 0xCB],
         "vmovdqu16": [0x62, 0xF1, 0xFF, 0x0B, 0x6F, 0xCB],
         "vmovdqu8z": [0x62, 0xF1, 0x7F, 0x8B, 0x6F, 0xCB],
         "vmovdqu16z": [0x62, 0xF1, 0xFF, 0x8B, 0x6F, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


OLD = pack(8, [0xA0 + i for i in range(16)])
SRC = pack(8, [0x20 + i for i in range(16)])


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
                                     (("x", 1), ("x", 3), (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0xFF, 0x8B, 0x6F, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vmovdqu16", "m", 16, (3 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF1, 0x7F, 0x8F, 0x6F, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vmovdqu8", "m", -16, (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0x51, 0x7F, 0x09, 0x6F, 0xCB])
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vmovdqu8", ("x", 9), ("x", 11), 1 << 8))
                # aaa=0 unmasked, 256/512-bit, broadcast,
                # V' cleared, wrong pp (66/F3/none), U=0,
                # vvvv!=1111, wrong mm, wrong opcode,
                # dest above xmm15, source above xmm15.
                for raw in ([0x62, 0xF1, 0x7F, 0x08, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x2B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x4B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x1B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x03, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7B, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x77, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF0, 0x7F, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0B, 0x6E, 0xCB],
                            [0x62, 0xE1, 0x7F, 0x0B, 0x6F, 0xCB],
                            [0x62, 0xA1, 0x7F, 0x0B, 0x6F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/VL vectors: source
            # bytes 20..2f, old dest a0..af.
            with self.subTest(mod=mod.__name__, op="vmovdqu8"):
                m = run(mod, CASES["vmovdqu8"], {1: OLD, 3: SRC}, k={3: 0x0005})
                self.assertEqual(m.xmm[1], pack(8, [0x20, 0xA1, 0x22] + [0xA0+i for i in range(3,16)]))
            with self.subTest(mod=mod.__name__, op="vmovdqu8z"):
                m = run(mod, CASES["vmovdqu8z"], {1: OLD, 3: SRC}, k={3: 0x0005})
                self.assertEqual(m.xmm[1], pack(8, [0x20, 0, 0x22] + [0]*13))
            with self.subTest(mod=mod.__name__, op="vmovdqu8-high"):
                m = run(mod, CASES["vmovdqu8"], {1: OLD, 3: SRC}, k={3: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0x20] + [0xA0+i for i in range(1,15)] + [0x2F]))
            with self.subTest(mod=mod.__name__, op="vmovdqu8z-full"):
                m = run(mod, CASES["vmovdqu8z"], {1: OLD, 3: SRC}, k={3: 0xFFFF})
                self.assertEqual(m.xmm[1], SRC)
            with self.subTest(mod=mod.__name__, op="vmovdqu16"):
                m = run(mod, CASES["vmovdqu16"], {1: OLD, 3: SRC}, k={3: 0x05})
                self.assertEqual(m.xmm[1], pack(8, [0x20,0x21,0xA2,0xA3,0x24,0x25] + [0xA0+i for i in range(6,16)]))
            with self.subTest(mod=mod.__name__, op="vmovdqu16z"):
                m = run(mod, CASES["vmovdqu16z"], {1: OLD, 3: SRC}, k={3: 0x05})
                self.assertEqual(m.xmm[1], pack(8, [0x20,0x21,0,0,0x24,0x25] + [0]*10))
            with self.subTest(mod=mod.__name__, op="vmovdqu16-a5"):
                m = run(mod, CASES["vmovdqu16"], {1: OLD, 3: SRC}, k={3: 0xA5})
                self.assertEqual(m.xmm[1], pack(8, [0x20,0x21,0xA2,0xA3,0x24,0x25,0xA6,0xA7,0xA8,0xA9,0x2A,0x2B,0xAC,0xAD,0x2E,0x2F]))
            with self.subTest(mod=mod.__name__, op="mem16z"):
                m = run(mod, [0x62, 0xF1, 0xFF, 0x8B, 0x6F, 0x48, 0x01],
                        {1: OLD}, {0: 0x1000}, {0x1010: SRC}, k={3: 0x05})
                self.assertEqual(m.xmm[1], pack(8, [0x20,0x21,0,0,0x24,0x25] + [0]*10))
            with self.subTest(mod=mod.__name__, op="mem8z-k7-neg"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x8F, 0x6F, 0x48, 0xFF],
                        {1: OLD}, {0: 0x1000}, {0x0FF0: SRC}, k={7: 0x8001})
                self.assertEqual(m.xmm[1], pack(8, [0x20] + [0]*14 + [0x2F]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x0B, 0x6F, 0xDB], {3: SRC}, k={3: 0x0005})
                self.assertEqual(m.xmm[3], pack(8, [0x20, 0x21, 0x22] + [0x20+i for i in range(3,16)]))
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vmovdqu8"], {1: OLD, 3: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
            with self.subTest(mod=mod.__name__, op="mask-zero-z"):
                m = run(mod, CASES["vmovdqu16z"], {1: OLD, 3: SRC}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
