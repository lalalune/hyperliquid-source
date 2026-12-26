import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115 as block  # noqa: E402
import consensus_signer_front_115 as signer  # noqa: E402

VA = 0x1000
MODULES = (block, signer)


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


def pack64(values):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(values))


def run(mod, code, xmm0=0, xmm1=0, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[1] = rcx
    emu.xmm = [0] * 16
    emu.xmm[0] = xmm0
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class MulpdUnpcklpdAndnpdTests(unittest.TestCase):
    def test_decode_forms(self):
        # 66 0f 59 c1 mulpd / 66 0f 14 c1 unpcklpd / 66 0f 55 c1 andnpd
        for mod in MODULES:
            for code, op in ((bytes.fromhex("660f59c1"), "mulpd"),
                             (bytes.fromhex("660f14c1"), "unpcklpd"),
                             (bytes.fromhex("660f55c1"), "andnpd")):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size), (op, 16, 4))
            # Sibling packed-double forms keep decoding as before.
            for code, op in ((bytes.fromhex("660f58c1"), "addpd"),
                             (bytes.fromhex("660f5cc1"), "subpd"),
                             (bytes.fromhex("660f5ec1"), "divpd"),
                             (bytes.fromhex("660f15c1"), "unpckhpd"),
                             (bytes.fromhex("660f54c1"), "andpd"),
                             (bytes.fromhex("660f56c1"), "orpd")):
                self.assertEqual(decode(mod, code).op, op)

    def test_mulpd_lanes(self):
        left = pack64([1.5, -2.0])
        right = pack64([4.0, 0.25])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f59c1"), left, right)
            self.assertEqual(emu.xmm[0], pack64([6.0, -0.5]))
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of and emu.pf)

    def test_mulpd_memory_source(self):
        # 66 0f 59 01 mulpd xmm0, [rcx]
        left = pack64([-0.0, 3.0])
        right = pack64([2.0, -1.5])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f5901"), left, 0,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(emu.xmm[0], pack64([-0.0, -4.5]))

    def test_unpcklpd_low_qwords(self):
        left = 0x1111111111111111_2222222222222222
        right = 0x3333333333333333_4444444444444444
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f14c1"), left, right)
            self.assertEqual(
                emu.xmm[0], 0x4444444444444444_2222222222222222)

    def test_andnpd_destination_inverted(self):
        # ANDNPD computes (~dest) & src, like ANDNPS/PANDN.
        left = 0xFF00FF00FF00FF00_0F0F0F0F0F0F0F0F
        right = (1 << 128) - 1
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f55c1"), left, right)
            self.assertEqual(emu.xmm[0], (~left) & right)
            emu, _ = run(mod, bytes.fromhex("660f55c1"), 0, left)
            self.assertEqual(emu.xmm[0], left)


if __name__ == "__main__":
    unittest.main()
