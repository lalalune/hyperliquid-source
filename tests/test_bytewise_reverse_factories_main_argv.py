"""main() must not exit 0 for an unknown subcommand: a typo would look
like success while cases.tsv was never written."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bytewise_reverse_factories115 as tool  # noqa: E402


class MainArgvTests(unittest.TestCase):
    def test_unknown_or_extra_arguments_fail(self):
        for argv in (["gen-case"], ["bogus", "x"], ["--help"],
                     ["gen-cases", "extra"]):
            self.assertEqual(tool.main(argv), 2, argv)

    def test_no_arguments_still_succeeds(self):
        self.assertEqual(tool.main([]), 0)


if __name__ == "__main__":
    unittest.main()
