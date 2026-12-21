"""Node #115 options-string parser: token offsets stay in the text."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import options_string_parser_115 as parser


class OptionsStringParserTests(unittest.TestCase):
    def test_parse_and_token(self):
        self.assertEqual(parser.parse("a=1;b={c=2}"),
                         (parser.OK, "", {"a": "1", "b": "c=2"}))
        self.assertEqual(parser.next_token("abc;def", 0), (None, "abc", 3))
        # The end itself is a valid empty-token position.
        self.assertEqual(parser.next_token("abc", 3), (None, "", None))

    def test_start_past_end_refused(self):
        # Past-the-end offsets previously returned the end's
        # empty-token success instead of refusing.
        for start in (4, 100, 10 ** 30):
            with self.assertRaisesRegex(ValueError, "past the end"):
                parser.next_token("abc", start)


if __name__ == '__main__':
    unittest.main()
