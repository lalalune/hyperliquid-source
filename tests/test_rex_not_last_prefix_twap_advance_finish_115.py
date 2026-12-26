#!/usr/bin/env python3
"""A REX byte is effective only immediately before the opcode (#115).

twap_advance_115 and twap_finish_115 collected legacy prefixes first
and then at most one REX, so a REX byte followed by a legacy prefix
left the legacy byte in the opcode position and the valid encoding
was rejected as undecodable: `48 66 89 d8` is `mov ax, bx` (the REX
is ignored, it does not immediately precede the opcode) and
`48 f3 0f 1e fa` is `endbr64`.  An earlier REX before a later one is
likewise ignored: `48 49 89 d8` is `mov r8, rbx`.  The ordinary
orderings keep their meaning: `66 48 89 d8` is `mov rax, rbx`
(REX.W wins over 66) and `48 89 d8` is `mov rax, rbx`.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115  # noqa: E402
import twap_finish_115  # noqa: E402

TOOLS = (twap_advance_115, twap_finish_115)
ENTRY = 0x1000


def decode(tool, raw):
    code = bytes(raw) + b"\x90" * 16
    return tool.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)


class RexNotLastPrefixTest(unittest.TestCase):
    def test_legacy_prefix_after_rex_voids_it(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 66 89 d8: mov ax, bx -- 16-bit, upper bits kept.
                row = decode(tool, [0x48, 0x66, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 0), ("r", 3), 2, 4))
                # 49 66 89 d8: REX.WB is void too, r8 is not touched.
                row = decode(tool, [0x49, 0x66, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 0), ("r", 3), 2, 4))
                # 48 f3 0f 1e fa: endbr64.
                row = decode(tool, [0x48, 0xF3, 0x0F, 0x1E, 0xFA])
                self.assertEqual((row.op, row.size), ("nop", 5))
                # 4c f2 0f 58 c1: addsd xmm0, xmm1, no REX.R extension.
                row = decode(tool, [0x4C, 0xF2, 0x0F, 0x58, 0xC1])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("addsd", ("x", 0), ("x", 1), 8, 5))

    def test_earlier_rex_ignored_later_rex_wins(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 49 89 d8: mov r8, rbx.
                row = decode(tool, [0x48, 0x49, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 8), ("r", 3), 8, 4))

    def test_ordinary_prefix_order_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 66 48 89 d8: mov rax, rbx (REX.W wins over 66).
                row = decode(tool, [0x66, 0x48, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 0), ("r", 3), 8, 4))
                # 48 89 d8: mov rax, rbx.
                row = decode(tool, [0x48, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 0), ("r", 3), 8, 3))
                # 66 89 d8: mov ax, bx.
                row = decode(tool, [0x66, 0x89, 0xD8])
                self.assertEqual((row.op, row.a, row.b, row.width, row.size),
                                 ("mov", ("r", 0), ("r", 3), 2, 3))

    def test_voided_rex_move_preserves_upper_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 0xDEADBEEF00001234
                machine.regs[tool.RBX] = 0x1111111100005678
                machine.step(decode(tool, [0x48, 0x66, 0x89, 0xD8]))
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF00005678)


if __name__ == "__main__":
    unittest.main()
