import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115 as quantities  # noqa: E402
import qty_map_entry_115 as qty  # noqa: E402

VA = 0x1000
MODULES = (quantities, qty)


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


def run(mod, code, regs=None, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    for reg, value in (regs or {}).items():
        emu.regs[reg] = value
    emu.xmm = [0] * 16
    emu.memory = Memory()
    for va, value in (mem or {}).items():
        emu.memory.write(va, 8, value)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class RorxTests(unittest.TestCase):
    def test_decode_rorx_and_siblings(self):
        for mod in MODULES:
            # rorx $13, %rbx, %rax / rorx $5, %ebx, %eax /
            # rorx $63, 0x10(%rbx), %rax / rorx $1, %r10, %r9
            row = decode(mod, bytes.fromhex("c4e3fbf0c30d"))
            self.assertEqual((row.op, row.a, row.b, row.width, row.size,
                              row.target),
                             ("rorx", ("r", 0), ("r", 3), 8, 6, 13))
            row = decode(mod, bytes.fromhex("c4e37bf0c305"))
            self.assertEqual((row.op, row.width, row.target),
                             ("rorx", 4, 5))
            row = decode(mod, bytes.fromhex("c4e3fbf043103f"))
            self.assertEqual((row.a, row.b, row.size, row.target),
                             (("r", 0), ("m", 3, None, 1, 16, False), 7, 63))
            row = decode(mod, bytes.fromhex("c443fbf0ca01"))
            self.assertEqual((row.a, row.b), (("r", 9), ("r", 10)))
            # Only the exact VEX form: wrong pp (66), L=1, wrong map
            # (0F38), non-ones vvvv, and a legacy prefix stay undecodable.
            for code in ("c4e3f9f0c30d", "c4e3fff0c30d", "c4e2fbf0c30d",
                         "c4e3f3f0c30d", "66c4e3fbf0c30d"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("c1c805")).op, "ror")

    def test_rorx_native_vectors_flags_preserved(self):
        for mod in MODULES:
            # Native BMI2 rorx on this host: rorx $13 of
            # 0x0123456789abcdef is 0x6f78091a2b3c4d5e; the 32-bit
            # rorx $5 of 0x89abcdef is 0x7c4d5e6f.
            emu, _ = run(mod, bytes.fromhex("c4e3fbf0c30d"),
                         {3: 0x0123456789ABCDEF})
            self.assertEqual(emu.regs[0], 0x6F78091A2B3C4D5E)
            self.assertEqual(emu.regs[3], 0x0123456789ABCDEF)
            emu, _ = run(mod, bytes.fromhex("c4e37bf0c305"),
                         {0: 0xFFFFFFFF00000000, 3: 0x89ABCDEF})
            self.assertEqual(emu.regs[0], 0x7C4D5E6F)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_rorx_memory_count_mask_and_high_regs(self):
        for mod in MODULES:
            # Memory source at [rbx+16], count 63: rotate right by 63
            # is rotate left by 1; the source memory is unchanged.
            emu, _ = run(mod, bytes.fromhex("c4e3fbf043103f"),
                         {3: 0x2000}, {0x2010: 0x8000000000000001})
            self.assertEqual(emu.regs[0], 0x0000000000000003)
            self.assertEqual(emu.memory.read(0x2010, 8),
                             0x8000000000000001)
            # Count is masked to the operand width: imm8 0x40 acts as
            # 0 for 64-bit, so the value passes through unchanged.
            emu, _ = run(mod, bytes.fromhex("c4e3fbf0c340"),
                         {3: 0x0123456789ABCDEF})
            self.assertEqual(emu.regs[0], 0x0123456789ABCDEF)
            # VEX.R/VEX.B reach r9/r10.
            emu, _ = run(mod, bytes.fromhex("c443fbf0ca01"),
                         {10: 0x0000000000000003})
            self.assertEqual(emu.regs[9], 0x8000000000000001)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)


if __name__ == "__main__":
    unittest.main()
