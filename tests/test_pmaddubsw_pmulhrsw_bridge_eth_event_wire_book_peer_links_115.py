import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115 as links  # noqa: E402
import bridge_eth_event_wire_115 as wire  # noqa: E402

VA = 0x1000
MODULES = (wire, links)
FORMS = [(0x04, "pmaddubsw"), (0x0B, "pmulhrsw")]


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


def run(mod, code, xmm=None, regs=None, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    for reg, value in (regs or {}).items():
        emu.regs[reg] = value
    emu.xmm = [0] * 16
    for reg, value in (xmm or {}).items():
        emu.xmm[reg] = value
    emu.memory = Memory()
    for va, (size, value) in (mem or {}).items():
        emu.memory.write(va, size, value)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


def s8(v):
    return v - 0x100 if v & 0x80 else v


def s16(v):
    return v - 0x10000 if v & 0x8000 else v


def expect(op, dst, src):
    out = 0
    for i in range(8):
        if op == "pmaddubsw":
            total = sum(((dst >> (16 * i + 8 * h)) & 0xFF)
                        * s8((src >> (16 * i + 8 * h)) & 0xFF)
                        for h in range(2))
            lane = min(0x7FFF, max(-0x8000, total)) & 0xFFFF
        else:
            a = s16((dst >> (16 * i)) & 0xFFFF)
            b = s16((src >> (16 * i)) & 0xFFFF)
            lane = (((a * b) >> 14) + 1) >> 1 & 0xFFFF
        out |= lane << (16 * i)
    return out


class PmaddubswPmulhrswTest(unittest.TestCase):
    def test_decode_forms(self):
        for mod in MODULES:
            for opcode, name in FORMS:
                row = decode(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]))
                self.assertEqual((row.op, row.size, row.width),
                                 (name, 5, 16), (mod.__name__, name))
                self.assertEqual(row.a, ("x", 1))
                self.assertEqual(row.b, ("x", 2))
                row = decode(mod, bytes([0x66, 0x0F, 0x38, opcode, 0x08]))
                self.assertEqual(row.b[0], "m")

    def test_reject_bare_f2_f3_and_neighbours(self):
        for mod in MODULES:
            for opcode, _ in FORMS:
                for prefix in (b"", b"\xF2", b"\xF3", b"\x66\xF2", b"\x66\xF3"):
                    with self.assertRaises(mod.EvidenceError):
                        decode(mod, prefix + bytes([0x0F, 0x38, opcode, 0xCA]))
            for opcode in (0x00, 0x05, 0x0A, 0x0C, 0x17):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]))

    def test_execute_register(self):
        dst = 0xFF80_0102_7F00_8080_1122_3344_5566_7788
        src = 0x8080_FF01_7F7F_0202_80FF_0102_FF80_7F01
        for mod in MODULES:
            for opcode, name in FORMS:
                emu, _ = run(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]),
                             xmm={1: dst, 2: src})
                self.assertEqual(emu.xmm[1], expect(name, dst, src),
                                 (mod.__name__, name))
                self.assertEqual(emu.xmm[2], src)
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)

    def test_saturation_and_rounding_edges(self):
        # pmaddubsw: 255*-128 + 255*-128 saturates low; 255*127*2 high.
        # pmulhrsw: (-32768)*(-32768) rounds to 32767 (wraps sign bit
        # pattern 0x8000 via the +1), 16384*16384 -> 8192.
        cases = [
            ("pmaddubsw", 0x04, 0xFFFF_FFFF, 0x8080_7F7F),
            ("pmulhrsw", 0x0B, 0x8000_4000, 0x8000_4000),
        ]
        for mod in MODULES:
            for name, opcode, dst_lo, src_lo in cases:
                emu, _ = run(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]),
                             xmm={1: dst_lo, 2: src_lo})
                self.assertEqual(emu.xmm[1], expect(name, dst_lo, src_lo),
                                 (mod.__name__, name))
        self.assertEqual(expect("pmaddubsw", 0xFFFF, 0x8080) & 0xFFFF, 0x8000)
        self.assertEqual(expect("pmaddubsw", 0xFFFF, 0x7F7F) & 0xFFFF, 0x7FFF)
        self.assertEqual(expect("pmulhrsw", 0x8000, 0x8000) & 0xFFFF, 0x8000)
        self.assertEqual(expect("pmulhrsw", 0x4000, 0x4000) & 0xFFFF, 0x2000)

    def test_execute_memory_source(self):
        dst = 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10
        src = 0x7F80_0102_FF03_7F04_0580_0607_0809_0A0B
        for mod in MODULES:
            for opcode, name in FORMS:
                emu, _ = run(mod, bytes([0x66, 0x0F, 0x38, opcode, 0x08]),
                             xmm={1: dst}, regs={0: 0x2000},
                             mem={0x2000: (16, src)})
                self.assertEqual(emu.xmm[1], expect(name, dst, src),
                                 (mod.__name__, name))

    def test_sibling_packsswb_crc32_still_decode(self):
        for mod in MODULES:
            self.assertEqual(decode(mod, bytes.fromhex("660f63ca")).op,
                             "packsswb")
            self.assertEqual(decode(mod, bytes.fromhex("f20f38f1c8")).op,
                             "crc32")


if __name__ == "__main__":
    unittest.main()
