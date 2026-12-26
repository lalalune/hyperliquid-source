import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115 as book  # noqa: E402
import const_name_flow_115 as const  # noqa: E402

VA = 0x1000
MODULES = (book, const)
MASK64 = (1 << 64) - 1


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
        emu.regs[reg] = value & MASK64
    emu.xmm = [0] * 16
    emu.memory = Memory()
    for va, (size, value) in (mem or {}).items():
        emu.memory.write(va, size, value)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


def signed_pair(dividend, width):
    """Split a signed double-width dividend into (rax, rdx) raw values."""
    mask = (1 << (8 * width)) - 1
    raw = dividend & ((1 << (16 * width)) - 1)
    return raw & mask, (raw >> (8 * width)) & mask


class IdivTests(unittest.TestCase):
    def test_decode_forms_and_sibling_div(self):
        for mod in MODULES:
            for code, width in ((bytes.fromhex("f6f9"), 1),    # idiv %cl
                                (bytes.fromhex("66f7f9"), 2),  # idiv %cx
                                (bytes.fromhex("f7f9"), 4),    # idiv %ecx
                                (bytes.fromhex("48f7f9"), 8),  # idiv %rcx
                                (bytes.fromhex("f738"), 4),    # idivl (%rax)
                                (bytes.fromhex("49f7f9"), 8)):  # idiv %r9
                row = decode(mod, code)
                self.assertEqual((row.op, row.width), ("idiv", width))
            # The unsigned sibling keeps decoding and executing.
            emu, row = run(mod, bytes.fromhex("f7f1"),
                           regs={0: 100, 1: 7})  # div %ecx
            self.assertEqual(row.op, "div")
            self.assertEqual((emu.regs[0], emu.regs[2]), (14, 2))

    def test_sign_combinations_all_widths(self):
        # Truncation toward zero: the remainder takes the dividend's
        # sign, never the divisor's (unlike Python floor division).
        cases = ((-100, 7, -14, -2), (100, -7, -14, 2),
                 (-100, -7, 14, -2), (100, 7, 14, 2), (-7, 100, 0, -7))
        codes = {1: "f6f9", 2: "66f7f9", 4: "f7f9", 8: "48f7f9"}
        for mod in MODULES:
            for width, code in codes.items():
                mask = (1 << (8 * width)) - 1
                for dividend, divisor, quotient, remainder in cases:
                    if width == 1:
                        regs = {0: dividend & 0xFFFF, 1: divisor & mask,
                                2: 0x5A5A}
                    else:
                        rax, rdx = signed_pair(dividend, width)
                        regs = {0: rax, 1: divisor & mask, 2: rdx}
                    emu, _ = run(mod, bytes.fromhex(code), regs=regs)
                    if width == 1:
                        self.assertEqual(emu.regs[0] & 0xFF,
                                         quotient & mask)
                        self.assertEqual((emu.regs[0] >> 8) & 0xFF,
                                         remainder & mask)
                        self.assertEqual(emu.regs[2], 0x5A5A)  # untouched
                    else:
                        self.assertEqual(emu.regs[0] & mask,
                                         quotient & mask)
                        self.assertEqual(emu.regs[2] & mask,
                                         remainder & mask)
                    self.assertEqual(emu.regs[1], divisor & mask)

    def test_upper_bits_and_memory_and_extended_source(self):
        for mod in MODULES:
            # Byte form preserves RAX above AX; 16-bit form preserves
            # the upper halves of RAX/RDX; 32-bit form zeroes them.
            emu, _ = run(mod, bytes.fromhex("f6f9"),
                         regs={0: 0x1122334455660000 | ((-100) & 0xFFFF),
                               1: 7})
            self.assertEqual(emu.regs[0],
                             0x1122334455660000 | 0xFEF2)
            rax, rdx = signed_pair(-100, 2)
            emu, _ = run(mod, bytes.fromhex("66f7f9"),
                         regs={0: 0xAABBCCDD00000000 | rax, 1: 7,
                               2: 0x1122334400000000 | rdx})
            self.assertEqual(emu.regs[0], 0xAABBCCDD00000000 | 0xFFF2)
            self.assertEqual(emu.regs[2], 0x1122334400000000 | 0xFFFE)
            rax, rdx = signed_pair(-100, 4)
            emu, _ = run(mod, bytes.fromhex("f7f9"),
                         regs={0: 0xDEADBEEF00000000 | rax, 1: 7,
                               2: 0xCAFEBABE00000000 | rdx})
            self.assertEqual(emu.regs[0], 0xFFFFFFF2)
            self.assertEqual(emu.regs[2], 0xFFFFFFFE)
            # Memory divisor: idivl (%rbx) with -7 stored at 0x2000.
            rax, rdx = signed_pair(100, 4)
            emu, _ = run(mod, bytes.fromhex("f73b"),
                         regs={0: rax, 2: rdx, 3: 0x2000},
                         mem={0x2000: (4, (-7) & 0xFFFFFFFF)})
            self.assertEqual((emu.regs[0], emu.regs[2]),
                             (0xFFFFFFF2, 2))
            # REX.B extended divisor register: idiv %r9.
            rax, rdx = signed_pair(-100, 8)
            emu, _ = run(mod, bytes.fromhex("49f7f9"),
                         regs={0: rax, 2: rdx, 9: 7})
            self.assertEqual(emu.regs[0], (-14) & MASK64)
            self.assertEqual(emu.regs[2], (-2) & MASK64)
            self.assertEqual(emu.regs[9], 7)

    def test_zero_and_overflow_halt_and_flags_untouched(self):
        codes = {1: "f6f9", 2: "66f7f9", 4: "f7f9", 8: "48f7f9"}
        for mod in MODULES:
            for width, code in codes.items():
                mask = (1 << (8 * width)) - 1
                lo = -(1 << (8 * width - 1))  # most negative quotient
                for dividend, divisor in ((100, 0), (lo, -1),
                                          (1 << (8 * width - 1), 1),
                                          (-(1 << (8 * width)), 1)):
                    if width == 1:
                        regs = {0: dividend & 0xFFFF, 1: divisor & mask}
                    else:
                        rax, rdx = signed_pair(dividend, width)
                        regs = {0: rax, 1: divisor & mask, 2: rdx}
                    with self.assertRaises(mod.Halt):
                        run(mod, bytes.fromhex(code), regs=regs)
                # The boundary quotient itself is representable.
                if width == 1:
                    regs = {0: lo & 0xFFFF, 1: 1}
                else:
                    rax, rdx = signed_pair(lo, width)
                    regs = {0: rax, 1: 1, 2: rdx}
                emu, _ = run(mod, bytes.fromhex(code), regs=regs)
                self.assertEqual(emu.regs[0] & mask, lo & mask)
                # EFLAGS are undefined for idiv: left as they were.
                self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                                and emu.pf and emu.af)


if __name__ == "__main__":
    unittest.main()
