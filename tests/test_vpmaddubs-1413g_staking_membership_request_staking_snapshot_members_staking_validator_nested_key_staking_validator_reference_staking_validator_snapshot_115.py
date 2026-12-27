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


# vpmaddubsw xmm1{k3}, xmm2, xmm3 and {z} form
# (EVEX.128.66.0F38 04 /r W=0; mm=10 = 0F38 map)
CASES = {"vpmaddubsw": [0x62, 0xF2, 0x6D, 0x0B, 0x04, 0xCB],
         "vpmaddubswz": [0x62, 0xF2, 0x6D, 0x8B, 0x04, 0xCB]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


# Native-verified vectors.  First source bytes are
# UNSIGNED, second source bytes SIGNED; per word
# lane the two products are summed and saturated
# to int16: 255*2+128*2=766, 255*127*2 saturates
# to 32767, 255*(-128)*2 saturates to -32768,
# 10*20+246*20=5120, 1*(-56)+2*(-56)=-168,
# 3*(-56)+4*(-56)=-392, 255*(-1)*2=-510,
# 100*2+100*2=400.  Old dest a000..a007, mask
# 0xa5 (8 word lanes, bits 0-7).
OLD = pack(16, [0xA000 + i for i in range(8)])
SRC1 = pack(8, [0xFF, 0x80, 0xFF, 0xFF, 0xFF, 0xFF,
                10, 0xF6, 1, 2, 3, 4,
                0xFF, 0xFF, 100, 100])
SRC2 = pack(8, [2, 2, 127, 127, 128, 128, 20, 20,
                200, 200, 200, 200, 0xFF, 0xFF, 2, 2])
ALL = pack(16, [0x02FE, 0x7FFF, 0x8000, 0x1400,
                0xFF58, 0xFE78, 0xFE02, 0x0190])
MERGE = pack(16, [0x02FE, 0xA001, 0x8000, 0xA003,
                  0xA004, 0xFE78, 0xA006, 0x0190])
ZERO = pack(16, [0x02FE, 0, 0x8000, 0, 0, 0xFE78, 0, 0x0190])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, "vpmaddubsw")
                    self.assertEqual(row.size, len(raw))
                    z = 1 << 16 if name.endswith("z") else 0
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3),
                                      2 | (3 << 8) | z))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x04, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaddubsw", "m", 16,
                                  2 | (7 << 8) | (1 << 16)))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x09, 0x04, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4], row.cc),
                                 ("vpmaddubsw", "m", -16, 2 | (1 << 8)))
                # aaa=0 unmasked, 256-bit, 512-bit,
                # broadcast, V' cleared, wrong pp,
                # U=0, W=1, wrong mm (0F, 0F3A,
                # none), wrong opcode, dest above
                # xmm15 (R' cleared), second source
                # above xmm15 (X cleared).
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x2B, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4B, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1B, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x03, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0B, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0B, 0x05, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0B, 0x04, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0B, 0x04, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="merge"):
                m = run(mod, CASES["vpmaddubsw"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xA5})
                self.assertEqual(m.xmm[1], MERGE)
            with self.subTest(mod=mod.__name__, op="zero-highmask"):
                # Word mask is 8 lanes (bits 0-7);
                # high mask bits must not leak in.
                m = run(mod, CASES["vpmaddubswz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0xFFA5})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="mem-z-k7"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x8F, 0x04, 0x48, 0x01],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x1010: SRC2},
                        k={7: 0xA5})
                self.assertEqual(m.xmm[1], ZERO)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x09, 0x04, 0x48, 0xFF],
                        {1: OLD, 2: SRC1}, {0: 0x1000}, {0x0FF0: SRC2},
                        k={1: 0xFF})
                self.assertEqual(m.xmm[1], ALL)
            with self.subTest(mod=mod.__name__, op="alias-second"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x04, 0xDB],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5})
                exp = pack(16, [(SRC2 >> (16 * i)) & 0xFFFF
                                if not (0xA5 >> i) & 1
                                else (MERGE >> (16 * i)) & 0xFFFF
                                for i in range(8)])
                self.assertEqual(m.xmm[3], exp)
            with self.subTest(mod=mod.__name__, op="alias-first"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x0B, 0x04, 0xD3],
                        {2: SRC1, 3: SRC2}, k={3: 0xA5})
                exp = pack(16, [(SRC1 >> (16 * i)) & 0xFFFF
                                if not (0xA5 >> i) & 1
                                else (MERGE >> (16 * i)) & 0xFFFF
                                for i in range(8)])
                self.assertEqual(m.xmm[2], exp)
            with self.subTest(mod=mod.__name__, op="mask-zero"):
                m = run(mod, CASES["vpmaddubsw"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, CASES["vpmaddubswz"],
                        {1: OLD, 2: SRC1, 3: SRC2}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()
