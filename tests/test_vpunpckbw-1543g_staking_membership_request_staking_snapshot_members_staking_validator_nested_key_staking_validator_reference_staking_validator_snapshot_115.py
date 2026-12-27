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


# vpunpcklbw/vpunpckhbw xmm1{k3}, xmm2, xmm3 and {z} forms
CASES = {"vpunpcklbw": [0x62, 0xF1, 0x6D, 0x0B, 0x60, 0xCB],
         "vpunpckhbw": [0x62, 0xF1, 0x6D, 0x0B, 0x68, 0xCB],
         "vpunpcklbwz": [0x62, 0xF1, 0x6D, 0x8B, 0x60, 0xCB],
         "vpunpckhbwz": [0x62, 0xF1, 0x6D, 0x8B, 0x68, 0xCB]}


def pack(lanes):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(lanes))


OLD = pack([160 + i for i in range(16)])
SRC1 = pack([10 + i for i in range(16)])
SRC2 = pack([100 + i for i in range(16)])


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
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x68, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc, row.size),
                                 ("vpunpckhbw", "m", 16,
                                  2 | (7 << 8) | (1 << 16), 7))
                row = dec(mod, [0x62, 0xF1, 0x6D, 0x09, 0x60, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpunpcklbw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256/512-bit,
                # broadcast, V' cleared, wrong pp
                # (none/F3/F2), U=0, wrong mm,
                # wrong opcode, W=1, dest/source
                # above xmm15.
                for raw in ([0x62, 0xF1, 0x6D, 0x08, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x2B, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x4B, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x1B, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x03, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x0B, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x0B, 0x60, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x0B, 0x68, 0xCB],
                            [0x62, 0xF1, 0x69, 0x0B, 0x60, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x60, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x60, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x68, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0xFF, 0xCB],
                            [0x62, 0xF1, 0xED, 0x0B, 0x60, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x0B, 0x60, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x0B, 0x68, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native vectors: src1 bytes 10..25,
            # src2 100..115, old 160..175.
            checks = [
                ("lo-full", CASES["vpunpcklbw"], 0xFFFF,
                 pack([10,100,11,101,12,102,13,103,14,104,15,105,16,106,17,107])),
                ("hi-full", CASES["vpunpckhbw"], 0xFFFF,
                 pack([18,108,19,109,20,110,21,111,22,112,23,113,24,114,25,115])),
                ("lo-merge-A5A5", CASES["vpunpcklbw"], 0xA5A5,
                 pack([10,161,11,163,164,102,166,103,14,169,15,171,172,106,174,107])),
                ("lo-zero-A5A5", CASES["vpunpcklbwz"], 0xA5A5,
                 pack([10,0,11,0,0,102,0,103,14,0,15,0,0,106,0,107])),
                ("hi-merge-5A5A", CASES["vpunpckhbw"], 0x5A5A,
                 pack([160,108,162,109,20,165,21,167,168,112,170,113,24,173,25,175])),
                ("hi-zero-5A5A", CASES["vpunpckhbwz"], 0x5A5A,
                 pack([0,108,0,109,20,0,21,0,0,112,0,113,24,0,25,0])),
                ("lo-mask0", CASES["vpunpcklbw"], 0, OLD),
                ("hi-mask0z", CASES["vpunpckhbwz"], 0, 0),
            ]
            for name, raw, mask, want in checks:
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {1: OLD, 2: SRC1, 3: SRC2}, k={3: mask})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="mem-hbw-k7z"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x8F, 0x68, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0x5A5A})
                self.assertEqual(m.xmm[1],
                                 pack([0,108,0,109,20,0,21,0,0,112,0,113,24,0,25,0]))
            with self.subTest(mod=mod.__name__, op="mem-lbw-negdisp"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x09, 0x60, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFFFF})
                self.assertEqual(m.xmm[1],
                                 pack([10,100,11,101,12,102,13,103,14,104,15,105,16,106,17,107]))
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x60, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5A5})
                self.assertEqual(m.xmm[2], pack([10, 11, 11, 13, 14, 102, 16, 103, 14, 19, 15, 21, 22, 106, 24, 107]))
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                m = run(mod, [0x62, 0xF1, 0x6D, 0x0B, 0x60, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5A5})
                self.assertEqual(m.xmm[3], pack([10, 101, 11, 103, 104, 102, 106, 103, 14, 109, 15, 111, 112, 106, 114, 107]))


if __name__ == "__main__":
    unittest.main()
