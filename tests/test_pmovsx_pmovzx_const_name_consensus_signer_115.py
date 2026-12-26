import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import const_name_flow_115 as const  # noqa: E402
import consensus_signer_front_115 as signer  # noqa: E402

VA = 0x1000
MODULES = (const, signer)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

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
    if hasattr(emu, "af"):
        emu.af = True
    emu.step(row)
    return emu, row


def widen(source, src_size, dst_size, signed):
    out = 0
    for index in range(16 // dst_size):
        lane = (source >> (8 * src_size * index)) & ((1 << (8 * src_size)) - 1)
        if signed and lane >> (8 * src_size - 1):
            lane -= 1 << (8 * src_size)
        out |= (lane & ((1 << (8 * dst_size)) - 1)) << (8 * dst_size * index)
    return out


FORMS = [
    # (opcode byte, op name, source bytes, src lane, dst lane)
    (0x20, "pmovsxbw", 8, 1, 2), (0x21, "pmovsxbd", 4, 1, 4),
    (0x22, "pmovsxbq", 2, 1, 8), (0x23, "pmovsxwd", 8, 2, 4),
    (0x24, "pmovsxwq", 4, 2, 8), (0x25, "pmovsxdq", 8, 4, 8),
    (0x30, "pmovzxbw", 8, 1, 2), (0x31, "pmovzxbd", 4, 1, 4),
    (0x32, "pmovzxbq", 2, 1, 8), (0x33, "pmovzxwd", 8, 2, 4),
    (0x34, "pmovzxwq", 4, 2, 8), (0x35, "pmovzxdq", 8, 4, 8),
]


class PmovsxPmovzxTest(unittest.TestCase):
    def test_decode_all_forms(self):
        for mod in MODULES:
            for opcode, name, src_bytes, _, _ in FORMS:
                row = decode(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]))
                self.assertEqual((row.op, row.size, row.width, row.cc),
                                 (name, 5, 16, src_bytes), (mod.__name__, name))
                self.assertEqual(row.a, ("x", 1))
                self.assertEqual(row.b, ("x", 2))
            # Sibling packsswb still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("660f63ca")).op,
                             "packsswb")
            # Bare/F2/F3 prefixes and other 0F 38 forms stay rejected.
            for code in ("0f3820ca", "f20f3820ca", "f30f3820ca",
                         "660f3800ca", "660f3826ca"):
                with self.assertRaises(mod.EvidenceError, msg=(mod.__name__, code)):
                    decode(mod, bytes.fromhex(code))

    def test_execute_register_source(self):
        source = 0x80FF7F01_80017FFE_80FF7F01_80017FFE
        for mod in MODULES:
            for opcode, name, src_bytes, src_size, dst_size in FORMS:
                emu, _ = run(mod, bytes([0x66, 0x0F, 0x38, opcode, 0xCA]),
                             xmm={1: (1 << 128) - 1, 2: source})
                expected = widen(source & ((1 << (8 * src_bytes)) - 1),
                                 src_size, dst_size, opcode < 0x30)
                self.assertEqual(emu.xmm[1], expected, (mod.__name__, name))
                self.assertEqual(emu.xmm[2], source)  # source untouched
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf)  # flags untouched

    def test_execute_memory_source_reads_only_named_bytes(self):
        for mod in MODULES:
            for opcode, name, src_bytes, src_size, dst_size in FORMS:
                value = 0x80FF7F0180017FFE
                # Poison every byte past the named source width.
                mem = {0x2000: (16, value | (0xA5A5A5A5A5A5A5A5 << 64))}
                emu, row = run(mod, bytes([0x66, 0x0F, 0x38, opcode, 0x08]),
                               regs={0: 0x2000}, mem=mem)
                expected = widen(value & ((1 << (8 * src_bytes)) - 1),
                                 src_size, dst_size, opcode < 0x30)
                self.assertEqual(emu.xmm[1], expected, (mod.__name__, name))
                self.assertEqual(row.size, 5)

    def test_sign_vs_zero_extension(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3820ca"),
                         xmm={2: 0xFF80_7F01_FF80_7F01})
            self.assertEqual(
                emu.xmm[1],
                0xFFFF_FF80_007F_0001_FFFF_FF80_007F_0001)
            emu, _ = run(mod, bytes.fromhex("660f3830ca"),
                         xmm={2: 0xFF80_7F01_FF80_7F01})
            self.assertEqual(
                emu.xmm[1],
                0x00FF_0080_007F_0001_00FF_0080_007F_0001)


if __name__ == "__main__":
    unittest.main()
