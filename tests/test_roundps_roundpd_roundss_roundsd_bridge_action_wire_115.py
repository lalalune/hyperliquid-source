import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as action  # noqa: E402
import bridge_eth_event_wire_115 as bridge  # noqa: E402

VA = 0x1000
MODULES = (bridge, action)
DST = sum((0xA0 + i) << (8 * i) for i in range(16))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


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


def run(mod, code, xmm1=DST, xmm2=0, rdx=0, mem=None):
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
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class RoundTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        # 66 0f 3a 08/09/0a/0b ca imm8 roundps/pd/ss/sd xmm1,xmm2
        for mod in MODULES:
            for code, op, width, imm in (
                    (bytes.fromhex("660f3a08ca01"), "roundps", 16, 1),
                    (bytes.fromhex("660f3a09ca02"), "roundpd", 16, 2),
                    (bytes.fromhex("660f3a0aca03"), "roundss", 4, 3),
                    (bytes.fromhex("660f3a0bca00"), "roundsd", 8, 0),
                    (bytes.fromhex("660f3a080a01"), "roundps", 16, 1)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 (op, width, 6, imm))
            # Sibling packed square root keeps decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f51ca")).op,
                             "sqrtpd")
            # Bare/f2/f3 0f 3a forms are invalid encodings.
            for code in (bytes.fromhex("0f3a08ca01"),
                         bytes.fromhex("f20f3a08ca01"),
                         bytes.fromhex("f30f3a0aca03"),
                         bytes.fromhex("66f30f3a09ca02")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_roundps_all_modes(self):
        src = pack32((1.5, 2.5, -1.5, -2.5))
        expect = {
            0: (2.0, 2.0, -2.0, -2.0),      # nearest, ties to even
            1: (1.0, 2.0, -2.0, -3.0),      # floor
            2: (2.0, 3.0, -1.0, -2.0),      # ceil
            3: (1.0, 2.0, -1.0, -2.0),      # truncate
        }
        for mod in MODULES:
            for imm, values in expect.items():
                emu, _ = run(mod, bytes.fromhex("660f3a08ca") + bytes([imm]),
                             xmm2=src)
                self.assertEqual(emu.xmm[1], pack32(values))
                self.assertEqual(emu.xmm[2], src)
            # imm8[2] selects MXCSR mode: the default is nearest-even,
            # overriding the imm8[1:0] floor bits in 0x05.
            emu, _ = run(mod, bytes.fromhex("660f3a08ca05"), xmm2=src)
            self.assertEqual(emu.xmm[1], pack32(expect[0]))

    def test_roundpd_and_special_values(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a09ca00"),
                         xmm2=pack64((1.5, -2.5)))
            self.assertEqual(emu.xmm[1], pack64((2.0, -2.0)))
            # Infinity passes through; a signalling NaN is quieted
            # with its payload kept.
            snan = 0x7FF0000000000001
            emu, _ = run(mod, bytes.fromhex("660f3a09ca01"),
                         xmm2=f64(math.inf) | snan << 64)
            self.assertEqual(emu.xmm[1],
                             f64(math.inf) | (snan | (1 << 51)) << 64)
            # Signed zeros: ceil(-0.5) and trunc(-0.5) give -0.0,
            # floor(0.5) gives +0.0.
            emu, _ = run(mod, bytes.fromhex("660f3a09ca02"),
                         xmm2=pack64((-0.5, 0.5)))
            self.assertEqual(emu.xmm[1], pack64((-0.0, 1.0)))
            emu, _ = run(mod, bytes.fromhex("660f3a09ca01"),
                         xmm2=pack64((-0.5, 0.5)))
            self.assertEqual(emu.xmm[1], pack64((-1.0, 0.0)))

    def test_roundss_roundsd_keep_destination_upper_lanes(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a0aca01"),
                         xmm2=pack32((-1.5, 9.0, 9.0, 9.0)))
            self.assertEqual(emu.xmm[1],
                             (DST & ~0xFFFFFFFF) | f32(-2.0))
            emu, _ = run(mod, bytes.fromhex("660f3a0bca02"),
                         xmm2=pack64((1.5, 9.0)))
            self.assertEqual(emu.xmm[1],
                             (DST & ((1 << 64) - 1) << 64) | f64(2.0))

    def test_memory_source(self):
        src = pack32((1.5, 2.5, -1.5, -2.5))
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a080a01"),
                         rdx=0x2000, mem={0x2000: src})
            self.assertEqual(emu.xmm[1], pack32((1.0, 2.0, -2.0, -3.0)))
            # Scalar memory source is m32 only.
            emu, _ = run(mod, bytes.fromhex("660f3a0a0a03"),
                         rdx=0x2000, mem={0x2000: f32(-1.5)})
            self.assertEqual(emu.xmm[1],
                             (DST & ~0xFFFFFFFF) | f32(-1.0))

    def test_flags_untouched(self):
        for mod in MODULES:
            for code in ("660f3a08ca00", "660f3a09ca01",
                         "660f3a0aca02", "660f3a0bca03"):
                emu, _ = run(mod, bytes.fromhex(code),
                             xmm2=pack64((1.5, -1.5)))
                self.assertTrue(all((emu.cf, emu.zf, emu.sf, emu.of,
                                     emu.pf, emu.af)))


if __name__ == "__main__":
    unittest.main()
