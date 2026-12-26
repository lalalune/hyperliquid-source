import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_insert_ring_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)


def f32(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]


def f64(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]


def pack32(values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


def pack64(values):
    return sum(f64(v) << (64 * i) for i, v in enumerate(values))


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, xmm1=0, xmm2=0, rdx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0] * 16
    emu.xmm[1] = xmm1
    emu.xmm[2] = xmm2
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class DppsDppdTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            for code, op, imm in (
                    (bytes.fromhex("660f3a40ca31"), "dpps", 0x31),
                    (bytes.fromhex("660f3a41ca31"), "dppd", 0x31),
                    (bytes.fromhex("660f3a400a31"), "dpps", 0x31)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 (op, 16, 6, imm))
            # bare / F2 / F3 / mixed prefixes stay undecodable
            for code in ("0f3a40ca31", "f20f3a40ca31", "f30f3a41ca31",
                         "66f20f3a40ca31", "f2660f3a41ca31"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling sqrtpd still decodes
            self.assertEqual(decode(mod, bytes.fromhex("660f51ca")).op,
                             "sqrtpd")

    def test_dpps_full_and_partial_masks(self):
        # dest (1,2,3,4) . src (5,6,7,8) = 5+12+21+32 = 70
        dest, src = pack32([1, 2, 3, 4]), pack32([5, 6, 7, 8])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a40caff"),
                         xmm1=dest, xmm2=src)
            self.assertEqual(emu.xmm[1], pack32([70, 70, 70, 70]))
            self.assertEqual(emu.xmm[2], src)
            # imm 0x31: products lanes 0,1 (5+12=17) into lane 0 only
            emu, _ = run(mod, bytes.fromhex("660f3a40ca31"),
                         xmm1=dest, xmm2=src)
            self.assertEqual(emu.xmm[1], pack32([17, 0, 0, 0]))
            # imm 0x00: no products, no dest lanes -> all zero
            emu, _ = run(mod, bytes.fromhex("660f3a40ca00"),
                         xmm1=dest, xmm2=src)
            self.assertEqual(emu.xmm[1], 0)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_dppd_masks_and_ignored_bits(self):
        # dest (1.5,-2) . src (4,0.5) = 6-1 = 5
        dest, src = pack64([1.5, -2.0]), pack64([4.0, 0.5])
        for mod in MODULES:
            # imm 0x33: both products, both dest lanes
            emu, _ = run(mod, bytes.fromhex("660f3a41ca33"),
                         xmm1=dest, xmm2=src)
            self.assertEqual(emu.xmm[1], pack64([5.0, 5.0]))
            # imm 0x12: only lane-0 product (6) into lane 1 only
            emu, _ = run(mod, bytes.fromhex("660f3a41ca12"),
                         xmm1=dest, xmm2=src)
            self.assertEqual(emu.xmm[1], pack64([0.0, 6.0]))
            self.assertEqual(emu.xmm[2], src)

    def test_memory_source(self):
        dest, src = pack32([1, 2, 3, 4]), pack32([5, 6, 7, 8])
        for mod in MODULES:
            # dpps xmm1, [rdx], 0xff
            emu, _ = run(mod, bytes.fromhex("660f3a400aff"),
                         xmm1=dest, rdx=0x2000, mem={0x2000: src})
            self.assertEqual(emu.xmm[1], pack32([70, 70, 70, 70]))


if __name__ == "__main__":
    unittest.main()
