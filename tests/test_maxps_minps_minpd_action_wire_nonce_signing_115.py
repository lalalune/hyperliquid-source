import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as nonce  # noqa: E402
import action_wire_signing_digest_115 as signing  # noqa: E402

VA = 0x1000
MODULES = (nonce, signing)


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


def pack32(values):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(values))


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
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class MaxMinPackedTests(unittest.TestCase):
    def test_decode_forms(self):
        # 0f 5f c1 maxps / 0f 5d c1 minps / 66 0f 5d c1 minpd
        for mod in MODULES:
            for code, op, size in ((bytes.fromhex("0f5fc1"), "maxps", 3),
                                   (bytes.fromhex("0f5dc1"), "minps", 3),
                                   (bytes.fromhex("660f5dc1"), "minpd", 4)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size), (op, 16, size))
            # Sibling forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f5fc1")).op, "maxpd")
            self.assertEqual(decode(mod, bytes.fromhex("f30f5fc1")).op, "maxss")
            self.assertEqual(decode(mod, bytes.fromhex("f20f5dc1")).op, "minsd")

    def test_maxps_minps_lanes(self):
        left = pack32([1.5, -2.0, 3.25, -0.0])
        right = pack32([1.25, -2.5, 4.0, 0.0])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f5fc1"), left, right)
            self.assertEqual(emu.xmm[0], pack32([1.5, -2.0, 4.0, 0.0]))
            emu, _ = run(mod, bytes.fromhex("0f5dc1"), left, right)
            self.assertEqual(emu.xmm[0], pack32([1.25, -2.5, 3.25, 0.0]))
            # Flags are untouched by the packed forms.
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf and emu.af)

    def test_nan_destination_yields_source_lane(self):
        nan = float("nan")
        left = pack32([nan, 2.0, nan, -1.0])
        right = pack32([7.0, nan, -3.0, nan])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f5fc1"), left, right)
            lanes = [struct.unpack("<f", struct.pack(
                "<I", (emu.xmm[0] >> (32 * i)) & 0xFFFFFFFF))[0]
                for i in range(4)]
            self.assertEqual(lanes[0], 7.0)
            self.assertNotEqual(lanes[1], lanes[1])  # source NaN wins
            self.assertEqual(lanes[2], -3.0)
            self.assertNotEqual(lanes[3], lanes[3])

    def test_minpd_lanes_and_memory_source(self):
        left = pack64([1.5, -2.0])
        right = pack64([1.25, -2.5])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f5dc1"), left, right)
            self.assertEqual(emu.xmm[0], pack64([1.25, -2.5]))
            # 0f 5f 01 = maxps (%rcx), %xmm0
            src = pack32([9.0, 0.5, 9.0, 0.5])
            emu, _ = run(mod, bytes.fromhex("0f5f01"),
                         pack32([1.0, 2.0, 3.0, 4.0]), rcx=0x2000,
                         mem={0x2000: src})
            self.assertEqual(emu.xmm[0], pack32([9.0, 2.0, 9.0, 4.0]))


if __name__ == "__main__":
    unittest.main()
