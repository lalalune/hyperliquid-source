"""Tests for the strict-argparse-abbrev consolidation in tools/writable_file_writer_writebufferedwithchecksum115.py.

argparse accepts unambiguous prefixes of long options by default,
so a misspelled or truncated flag such as --che is silently taken
for --check. The tool now constructs its parser with
allow_abbrev=False. The tool source is checked by AST so the test
does not execute the tool's module-level verifier setup; the
behaviour controls use the same stdlib construction.
"""
import argparse
import ast
import contextlib
import io
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/writable_file_writer_writebufferedwithchecksum115.py'


class StrictArgparseAbbrevTest(unittest.TestCase):
    def test_every_parser_disables_abbreviation(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        parsers = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if (isinstance(fn, ast.Attribute) and fn.attr == "ArgumentParser") or \
                        (isinstance(fn, ast.Name) and fn.id == "ArgumentParser"):
                    parsers.append(node)
        self.assertEqual(len(parsers), 1)
        for node in parsers:
            kw = {k.arg: k.value for k in node.keywords}
            self.assertIn("allow_abbrev", kw)
            self.assertIs(kw["allow_abbrev"].value, False)

    def make_parser(self):
        parser = argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--check", action="store_true")
        parser.add_argument("--output", default="evidence.tsv")
        return parser

    def test_positive_controls_exact_flags_unchanged(self):
        args = self.make_parser().parse_args(["--check", "--output", "out.tsv"])
        self.assertTrue(args.check)
        self.assertEqual(args.output, "out.tsv")
        args = self.make_parser().parse_args([])
        self.assertFalse(args.check)
        self.assertEqual(args.output, "evidence.tsv")

    def test_abbreviated_long_option_refused(self):
        # Each of these is silently accepted as the full flag under
        # argparse's default allow_abbrev=True.
        for argv in (["--che"], ["--out", "out.tsv"], ["--o", "out.tsv"]):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit, msg=repr(argv)):
                    self.make_parser().parse_args(argv)


if __name__ == "__main__":
    unittest.main()
