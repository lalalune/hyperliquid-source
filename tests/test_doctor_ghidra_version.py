import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from doctor import _ghidra_version


def version_of(text):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        props = home / "Ghidra/application.properties"
        props.parent.mkdir(parents=True)
        props.write_text(text, encoding="utf-8")
        return _ghidra_version(home)


class GhidraVersionPropertiesTests(unittest.TestCase):
    def test_whitespace_only_separator(self):
        self.assertEqual(version_of("application.version 11.3.2\n"), "11.3.2")

    def test_line_continuation_joins_the_version(self):
        self.assertEqual(
            version_of("application.version=11.3.\\\n  2\n"), "11.3.2")

    def test_escaped_dot_in_key_and_last_key_wins(self):
        self.assertEqual(
            version_of("application.version=9.0\n"
                       "application\\.version : 11.3.2\n"),
            "11.3.2")

    def test_comment_and_empty_value_stay_unreported(self):
        self.assertIsNone(version_of("# application.version=9.0\n"
                                     "application.version=\n"))


if __name__ == "__main__":
    unittest.main()
