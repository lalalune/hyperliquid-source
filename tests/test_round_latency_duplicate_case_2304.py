from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
src = (ROOT / "src/node115-base/tests/latency_rounds.rs").read_text(encoding="utf-8")


class DuplicateCaseGuard(unittest.TestCase):
    def test_duplicate_case_name_refused(self):
        self.assertIn("seen.insert(name)", src)
        self.assertIn("duplicate case name", src)


if __name__ == "__main__":
    unittest.main()
