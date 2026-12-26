import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def dec(code, va=0x1000):
    code = bytes(code) + b"\x90" * 16
    return x86_115.decode(lambda a, n: code[a - va:a - va + n], va)


class SetccExtensionTests(unittest.TestCase):
    """SETcc is 0F 90-9F /0: the ModRM reg field is an opcode
    extension, not a register. /1-/7 are not SETcc and must be
    refused instead of decoding as a setcc to the r/m operand
    (precedent: merged #21948 setne /0 for per-tool copies)."""

    def test_nonzero_extension_refused(self):
        for cc in range(16):
            for ext in (1, 7):
                code = [0x0F, 0x90 + cc, 0xC0 | (ext << 3)]  # mod=3, rm=rax
                with self.assertRaises(x86_115.EvidenceError, msg=bytes(code).hex()):
                    dec(code)
        # memory form: 0F 95 78 00 = setne /7 [rax]
        with self.assertRaises(x86_115.EvidenceError):
            dec([0x0F, 0x95, 0x78, 0x00])

    def test_zero_extension_still_decodes(self):
        for cc in range(16):
            insn = dec([0x0F, 0x90 + cc, 0xC0])
            self.assertEqual(insn.op, "set")
            self.assertEqual(insn.cc, cc)
        # REX.R does not turn the extension into a register either:
        # 44 0F 95 C0 is still /0 and decodes, 44 0F 95 C8 is /1.
        self.assertEqual(dec([0x44, 0x0F, 0x95, 0xC0]).op, "set")
        with self.assertRaises(x86_115.EvidenceError):
            dec([0x44, 0x0F, 0x95, 0xC8])


if __name__ == "__main__":
    unittest.main()
