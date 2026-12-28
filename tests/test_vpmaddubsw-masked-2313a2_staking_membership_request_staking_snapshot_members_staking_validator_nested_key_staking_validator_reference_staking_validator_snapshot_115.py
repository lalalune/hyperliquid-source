import pathlib
import struct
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
    machine.k = [0xFFFF] * 8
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

# vpmaddubsw xmm1{k2}, xmm2, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x6D, 0x8A if z else 0x0A, 0x04, 0xCB]


HIGH = [0x62, 0x52, 0x2D, 0x0F, 0x04, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0x6D, 0x0A, 0x04, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM16 = [0x62, 0xF2, 0x6D, 0x0A, 0x04, 0x48, 0x01]  # [rax+16]
MEMNEG = [0x62, 0xF2, 0x6D, 0x0A, 0x04, 0x48, 0xFF]  # [rax-16]
SIB = [0x62, 0xB2, 0x6D, 0x0B, 0x04, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS1 = [0x62, 0xF2, 0x6D, 0x0A, 0x04, 0xD3]  # xmm2{k2}, xmm2, xmm3
ALIAS1_Z = [0x62, 0xF2, 0x6D, 0x8A, 0x04, 0xD3]
ALIAS2 = [0x62, 0xF2, 0x6D, 0x0A, 0x04, 0xC9]  # xmm1{k2}, xmm2, xmm1


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFF) << (8 * lane)
    return result


def pack_words(values):
    result = 0
    for lane, value in enumerate(values):
        result |= (value & 0xFFFF) << (16 * lane)
    return result


S1 = pack_bytes([255, 255, 255, 255, 10, 20, 0, 128,
                 200, 100, 1, 2, 255, 17, 64, 32])
S2 = pack_bytes([127, 127, -128, -128, 3, -4, 127, 1,
                 -1, 2, -128, 127, 0, -17, 64, -32])
PROD = [0x7FFF, 0x8000, 0xFFCE, 0x0080,
        0x0000, 0x007E, 0xFEDF, 0x0C00]
OLDW = [0x1111, 0x2222, 0x3333, 0x4444,
        0x5555, 0x6666, 0x7777, 0x8888]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmaddubsw", ("x", 1), ("x", 3), 2 | 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.b, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 3 << 12))
                # unmasked, z without mask, EVEX.b
                # register/memory, L'L, V'=0 (src1
                # xmm18), W=1, pp none/F3/F2, U=0,
                # m-mmmm 00/0F/0F3A, other opcode,
                # dest17/src2-19, reserved P0,
                # legacy/REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x08, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x1A, 0x04, 0x08],
                            [0x62, 0xF2, 0x6D, 0x2A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x4A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x6A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x02, 0x04, 0xCB],
                            [0x62, 0xF2, 0xED, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x69, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x0A, 0x05, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x0A, 0x04, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x0A, 0x04, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: unsigned src1 bytes
        # and signed src2 bytes above give
        # saturated word products PROD
        # (32767, -32768, -50, 128, 0, 126,
        # -289, 3072); old dest words OLDW.
        old = pack_words(OLDW)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask in ((base(), 0xFF), (base(z=1), 0xFF),
                                  (base(), 0), (base(z=1), 0),
                                  (base(), 0x55), (base(z=1), 0x55),
                                  (base(), 0xAA), (base(z=1), 0xAA),
                                  # mask bits above lane 7 ignored
                                  (base(), 0x100), (base(z=1), 0x100),
                                  (base(), 0x1FF), (base(), 0xFFFF)):
                    want = [PROD[lane] if (mask >> lane) & 1
                            else (0 if raw[3] >> 7 else OLDW[lane])
                            for lane in range(8)]
                    m = run(mod, raw, {1: old, 2: S1, 3: S2}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_words(want), (raw, mask))
                    self.assertEqual(m.xmm[2], S1)
                    self.assertEqual(m.xmm[3], S2)
                m = run(mod, HIGH, {9: old, 10: S1, 11: S2}, k={7: 0x55})
                self.assertEqual(m.xmm[9], pack_words(
                    [PROD[lane] if (0x55 >> lane) & 1 else OLDW[lane]
                     for lane in range(8)]))
                # mem128 second source (native)
                m = run(mod, MEM, {1: old, 2: S1}, {0: 0x1000},
                        {0x1000: S2}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_words(
                    [PROD[lane] if (0x55 >> lane) & 1 else OLDW[lane]
                     for lane in range(8)]))
                m = run(mod, MEM16, {1: old, 2: S1}, {0: 0x1000},
                        {0x1010: S2}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(PROD))
                m = run(mod, SIB, {1: old, 2: S1}, {1: 0x1000, 8: 0x10},
                        {0x1010: S2}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(PROD))
                # alias dest = src1 (native, mask 0x55)
                s1w = [(S1 >> (16 * lane)) & 0xFFFF for lane in range(8)]
                m = run(mod, ALIAS1, {2: S1, 3: S2}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words(
                    [PROD[lane] if (0x55 >> lane) & 1 else s1w[lane]
                     for lane in range(8)]))
                m = run(mod, ALIAS1, {2: S1, 3: S2}, k={2: 0})
                self.assertEqual(m.xmm[2], S1)
                m = run(mod, ALIAS1_Z, {2: S1, 3: S2}, k={2: 0x55})
                self.assertEqual(m.xmm[2], pack_words(
                    [PROD[lane] if (0x55 >> lane) & 1 else 0
                     for lane in range(8)]))
                # alias dest = src2: src2 bytes are
                # the old dest words read as bytes
                m = run(mod, ALIAS2, {1: old, 2: S1}, k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, ALIAS2, {1: S2, 2: S1}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_words(PROD))


if __name__ == "__main__":
    unittest.main()
