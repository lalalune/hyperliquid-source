import argparse, ast, contextlib, io, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/writable_file_writer_writebufferedwithchecksum115.py'
class StrictAllowAbbrevTest(unittest.TestCase):
    def test_every_parser_rejects_abbreviations(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        sites = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                f = n.func
                name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
                if name in ("ArgumentParser", "add_parser"):
                    sites.append(n)
        self.assertTrue(sites)
        for n in sites:
            kw = [k for k in n.keywords if k.arg == "allow_abbrev"]
            self.assertEqual(len(kw), 1, "parser without allow_abbrev=False accepts abbreviated long options")
            self.assertIsInstance(kw[0].value, ast.Constant)
            self.assertIs(kw[0].value.value, False)
    def test_abbreviation_defect_and_positive_control(self):
        # The defect: argparse defaults to allow_abbrev=True, so a truncated
        # or mistyped long option silently runs as the full option.
        loose = argparse.ArgumentParser()
        loose.add_argument("--output")
        loose.add_argument("--verify", action="store_true")
        self.assertEqual(loose.parse_args(["--out", "x"]).output, "x")
        self.assertTrue(loose.parse_args(["--ver"]).verify)
        strict = argparse.ArgumentParser(allow_abbrev=False)
        strict.add_argument("--output")
        strict.add_argument("--verify", action="store_true")
        # Positive control: exact long options behave exactly as before.
        self.assertEqual(strict.parse_args(["--output", "x"]).output, "x")
        self.assertTrue(strict.parse_args(["--verify"]).verify)
        for argv in (["--out", "x"], ["--ver"]):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    strict.parse_args(argv)
if __name__ == '__main__': unittest.main()
