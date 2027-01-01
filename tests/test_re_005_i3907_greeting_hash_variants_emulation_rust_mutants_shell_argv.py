import subprocess
import sys
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3907-greeting-hash-variants-emulation/rust_mutants.py'
MARKER = '["cargo", "test", "--offline", "--test", "greeting_hash_variants_emulation_115"]'
class ShellArgvTest(unittest.TestCase):
    def test_no_shell_and_argv_marker_present(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertNotIn("shell=True", src)
        self.assertIn(MARKER, src)
    def test_argv_passes_metacharacters_as_one_argument(self):
        # Positive control: an argv list passes spaces/semicolons verbatim as a
        # single argument, where a shell string would split/execute them.
        tricky = "a b; echo injected $(id)"
        out = subprocess.run([sys.executable, "-c",
                              "import sys; print(repr(sys.argv[1]))", tricky],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout.strip(), repr(tricky))
    def test_line_filter_positive_control(self):
        lines = ["Compiling x", "test result: FAILED. 0 passed", "noise",
                 "thread panicked at src/lib.rs:1", "error[E0308]: mismatch",
                 "test result: ok"]
        kept = [line for line in lines
                if line.startswith("test result") or "panicked" in line
                or line.startswith("error")][:3]
        self.assertEqual(kept, ["test result: FAILED. 0 passed",
                                "thread panicked at src/lib.rs:1",
                                "error[E0308]: mismatch"])
if __name__ == "__main__":
    unittest.main()
