import ast
import subprocess
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'


class SubprocessEncodingTest(unittest.TestCase):
    def test_no_bare_text_mode_site(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        sites = 0
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("run", "Popen", "check_output", "call", "check_call")
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "subprocess"):
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                if isinstance(kw.get("text"), ast.Constant) and kw["text"].value is True:
                    sites += 1
                    self.assertIn("encoding", kw, "bare text-mode site line %s" % node.lineno)
                    self.assertEqual(kw["encoding"].value, "utf-8")
        self.assertGreaterEqual(sites, 1)

    def test_utf8_child_output_decodes_identically(self):
        # Positive control: ASCII output is unchanged; non-ASCII UTF-8
        # child output decodes exactly instead of via the locale codec.
        code = "import sys; sys.stdout.buffer.write('caf\\u00e9 \\u20ac\\n'.encode('utf-8'))"
        r = subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, encoding="utf-8", check=True)
        self.assertEqual(r.stdout, "caf\u00e9 \u20ac\n")
        r2 = subprocess.run([sys.executable, "-c", "print('plain')"],
                            capture_output=True, text=True,
                            encoding="utf-8", check=True)
        self.assertEqual(r2.stdout, "plain\n")

    def test_wrong_codec_counterexample(self):
        # A locale codec that is not UTF-8 (modelled with ascii) either
        # raises or mangles the same bytes the fixed call decodes exactly.
        code = "import sys; sys.stdout.buffer.write('caf\\u00e9\\n'.encode('utf-8'))"
        with self.assertRaises(UnicodeDecodeError):
            subprocess.run([sys.executable, "-c", code], capture_output=True,
                           text=True, encoding="ascii", check=True)


if __name__ == "__main__":
    unittest.main()
