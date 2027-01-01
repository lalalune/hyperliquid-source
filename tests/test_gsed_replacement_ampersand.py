import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "gsed", ROOT / "research/work-items/RE-001-i3928-staking-list-data/gsed.py")
gsed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gsed)


class ReplacementTest(unittest.TestCase):
    def sub(self, script, text):
        return gsed.run([gsed.parse(script)], text)

    def test_ampersand_is_whole_match(self):
        self.assertEqual(self.sub("s/ab/[&]/", "xabx\n"), "x[ab]x\n")

    def test_backreferences(self):
        self.assertEqual(self.sub(r"s/\(a\)\(b\)/\2\1/", "ab\n"), "ba\n")

    def test_escaped_ampersand_and_backslash_are_literal(self):
        self.assertEqual(self.sub(r"s/a/\&\\/", "a\n"), "&\\\n")

    def test_plain_and_global_unchanged(self):
        self.assertEqual(self.sub("s/a/b/", "aaa\n"), "baa\n")
        self.assertEqual(self.sub("s/a/b/g", "aaa\n"), "bbb\n")

    def test_unknown_backreference_refused(self):
        with self.assertRaisesRegex(SystemExit, "sed form not known"):
            gsed.parse(r"s/a/\1/")


if __name__ == "__main__":
    unittest.main()
