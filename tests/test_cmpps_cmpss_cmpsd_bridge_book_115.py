import math
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115 as book  # noqa: E402
import bridge_eth_event_wire_115 as bridge  # noqa: E402

VA = 0x1000
MODULES = (bridge, book)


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
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class CmppsCmpssCmpsdTests(unittest.TestCase):
    def test_decode_forms(self):
        # 0f c2 c1 ib cmpps / f3 0f c2 c1 ib cmpss / f2 0f c2 c1 ib cmpsd
        for mod in MODULES:
            for code, op, width, size in (
                    (bytes.fromhex("0fc2c100"), "cmpps", 16, 4),
                    (bytes.fromhex("f30fc2c101"), "cmpss", 4, 5),
                    (bytes.fromhex("f20fc2c102"), "cmpsd", 8, 5)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size), (op, width, size))
            # Last mandatory prefix wins when both F2 and F3 appear.
            row = decode(mod, bytes.fromhex("f3f20fc2c100"))
            self.assertEqual((row.op, row.width, row.size), ("cmpsd", 8, 6))
            row = decode(mod, bytes.fromhex("f2f30fc2c100"))
            self.assertEqual((row.op, row.width, row.size), ("cmpss", 4, 6))
            # Sibling packed-double form keeps decoding as before.
            row = decode(mod, bytes.fromhex("660fc2c105"))
            self.assertEqual((row.op, row.width, row.target), ("cmppd", 16, 5))

    def test_cmpps_lanes_and_predicates(self):
        left = pack32([1.0, 2.0, 3.0, math.nan])
        right = pack32([1.0, 3.0, 2.0, 1.0])
        # EQ, LT, LE, UNORD, NEQ, NLT, NLE, ORD per lane (low to high).
        expected = {
            0: [1, 0, 0, 0], 1: [0, 1, 0, 0], 2: [1, 1, 0, 0],
            3: [0, 0, 0, 1], 4: [0, 1, 1, 1], 5: [1, 0, 1, 1],
            6: [0, 0, 1, 1], 7: [1, 1, 1, 0],
        }
        for mod in MODULES:
            for pred, lanes in expected.items():
                emu, _ = run(mod, bytes([0x0F, 0xC2, 0xC1, pred]), left, right)
                want = sum(0xFFFFFFFF << (32 * i)
                           for i, on in enumerate(lanes) if on)
                self.assertEqual(emu.xmm[0], want, (mod.__name__, pred))
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)

    def test_cmpps_memory_source(self):
        # 0f c2 01 01 cmpltps xmm0, [rcx]
        left = pack32([1.0, 5.0, 2.0, 2.0])
        right = pack32([2.0, 5.0, 1.0, 3.0])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0fc20101"), left, 0,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(
                emu.xmm[0], 0xFFFFFFFF | 0xFFFFFFFF << 96)

    def test_cmpss_scalar_preserves_upper(self):
        upper = 0xA5A5A5A5_5A5A5A5A_12345678 << 32
        for mod in MODULES:
            # f3 0f c2 c1 01 cmpltss: 1.0 < 2.0 true, upper kept.
            emu, _ = run(mod, bytes.fromhex("f30fc2c101"),
                         upper | pack32([1.0]), pack32([2.0]))
            self.assertEqual(emu.xmm[0], upper | 0xFFFFFFFF)
            # f3 0f c2 c1 00 cmpeqss: false lane, upper still kept.
            emu, _ = run(mod, bytes.fromhex("f30fc2c100"),
                         upper | pack32([1.0]), pack32([2.0]))
            self.assertEqual(emu.xmm[0], upper)
            # NaN: UNORD (3) true, ORD (7) false.
            emu, _ = run(mod, bytes.fromhex("f30fc2c103"),
                         upper | pack32([math.nan]), pack32([2.0]))
            self.assertEqual(emu.xmm[0], upper | 0xFFFFFFFF)
            emu, _ = run(mod, bytes.fromhex("f30fc2c107"),
                         upper | pack32([math.nan]), pack32([2.0]))
            self.assertEqual(emu.xmm[0], upper)

    def test_cmpsd_scalar_preserves_upper(self):
        upper = 0xDEADBEEFCAFEBABE << 64
        for mod in MODULES:
            # f2 0f c2 c1 02 cmplesd: 2.0 <= 2.0 true, upper kept.
            emu, _ = run(mod, bytes.fromhex("f20fc2c102"),
                         upper | pack64([2.0]), pack64([2.0]))
            self.assertEqual(emu.xmm[0], upper | 0xFFFFFFFFFFFFFFFF)
            # f2 0f c2 c1 01 cmpltsd: false.
            emu, _ = run(mod, bytes.fromhex("f20fc2c101"),
                         upper | pack64([2.0]), pack64([2.0]))
            self.assertEqual(emu.xmm[0], upper)
            # NaN: NEQ (4) true, EQ (0) false; memory source 8 bytes.
            emu, _ = run(mod, bytes.fromhex("f20fc2c104"),
                         upper | pack64([math.nan]), pack64([2.0]))
            self.assertEqual(emu.xmm[0], upper | 0xFFFFFFFFFFFFFFFF)
            # f2 0f c2 01 00 cmpeqsd xmm0, [rcx]
            emu, _ = run(mod, bytes.fromhex("f20fc20100"),
                         upper | pack64([3.5]), 0,
                         rcx=0x2000, mem={0x2000: pack64([3.5])})
            self.assertEqual(emu.xmm[0], upper | 0xFFFFFFFFFFFFFFFF)


if __name__ == "__main__":
    unittest.main()
