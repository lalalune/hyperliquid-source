#!/usr/bin/env python3
"""LEA r, m has no register form: mod == 3 is #UD (#115).

Both interpreters already decode LEA (8d /r), but accepted a register
source such as 48 8d c0 (lea rax, rax) and 8d c0 (lea eax, eax).
Hardware raises #UD for those encodings, and ea() cannot take the
('reg', n) operand, so execution died with a bare ValueError instead
of the tools' Reject.  Memory-source LEA forms must keep decoding.
"""
import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda data: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace())
import dex_kind_state_codec_115 as dex  # noqa: E402
import evm_call_outcome_codec_115 as evm  # noqa: E402

CODE = 0x10000


class Image:
    def __init__(self, code):
        self.code = code + b"\x00" * 16
        self.cache = {}

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


class LeaRegisterSource(unittest.TestCase):
    def test_register_source_refused(self):
        for mod in (dex, evm):
            for code in (bytes([0x48, 0x8D, 0xC0]),   # lea rax, rax (#UD)
                         bytes([0x8D, 0xC0]),          # lea eax, eax (#UD)
                         bytes([0x4C, 0x8D, 0xC0])):   # lea r8, rax (#UD)
                with self.subTest(mod=mod.__name__, code=code.hex()):
                    with self.assertRaises(mod.Reject):
                        mod.decode(Image(code), CODE)

    def test_memory_source_control(self):
        for mod in (dex, evm):
            with self.subTest(mod=mod.__name__):
                ins = mod.decode(Image(bytes([0x48, 0x8D, 0x45, 0x08])), CODE)
                self.assertEqual((ins.op, ins.length), ("lea", 4))
                self.assertEqual(ins.rm[0], "mem")
                ins = mod.decode(Image(bytes([0x48, 0x8D, 0x05, 0, 0, 0, 0])), CODE)
                self.assertEqual((ins.op, ins.length), ("lea", 7))
                self.assertTrue(ins.rm[5])  # rip-relative


if __name__ == "__main__":
    unittest.main()
