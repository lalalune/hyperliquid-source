"""movzx r15d, r/m8 (REX.R 0f b6 /7) is a write to r15."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_step_observer_x50_115 as mod  # noqa: E402


class MovzxWritesR15(unittest.TestCase):
    def scan(self, code):
        return mod.writes_r15(bytes.fromhex(code))

    def test_movzx_into_r15_is_found(self):
        # movzx r15d, al ; movzx r15d, byte [rbx+0x25c] ; movzx r15, ax
        for code in ("440fb6f8", "440fb6bb5c020000", "4c0fb7f8"):
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [0])

    def test_offset_inside_a_window(self):
        self.assertEqual(self.scan("9090440fb6f890"), [2])

    def test_movzx_elsewhere_is_ignored(self):
        # movzx edi, al (no REX.R) ; movzx r14d, al ; movzx eax, r15b (r15 is the source)
        for code in ("400fb6f8", "440fb6f0", "410fb6c7"):
            with self.subTest(code=code):
                self.assertEqual(self.scan(code), [])

    def test_other_writes_and_truncation_unchanged(self):
        self.assertEqual(self.scan("4989c790"), [0])     # mov r15, rax
        self.assertEqual(self.scan("4c8b3890"), [0])     # mov r15, [rax]
        self.assertEqual(self.scan("415f90"), [0])       # pop r15
        self.assertEqual(self.scan("440fb6"), [])


if __name__ == "__main__":
    unittest.main()
