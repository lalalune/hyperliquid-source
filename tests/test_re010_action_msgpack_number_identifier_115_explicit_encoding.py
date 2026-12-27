"""Explicit-encoding tests for re010-action-msgpack-number-identifier-115.

Path.read_text()/write_text() and text-mode open() without
encoding= use the locale-preferred encoding: under a C/ascii
locale, non-ASCII source or evidence text raises
UnicodeDecodeError/UnicodeEncodeError, and under a legacy
8-bit locale the same text lands as different bytes. The tool
pins encoding='utf-8' on every text-I/O site. Positive
controls: ascii content round-trips byte-identically, and
explicit utf-8 round-trips non-ASCII even when the process
locale encoding is ascii.
"""
import ast
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re010_action_msgpack_number_identifier_115.py"


def unpinned_text_io(tree):
    bad = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        if any(k.arg == "encoding" for k in n.keywords):
            continue
        if isinstance(n.func, ast.Attribute) and \
                n.func.attr in ("read_text", "write_text"):
            bad.append(n.lineno)
        elif isinstance(n.func, ast.Name) and n.func.id == "open":
            mode = "r"
            if len(n.args) >= 2 and isinstance(
                    n.args[1], ast.Constant):
                mode = n.args[1].value
            if isinstance(mode, str) and "b" not in mode:
                bad.append(n.lineno)
    return bad


class ExplicitEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_unpinned_text_io_remain(self):
        self.assertEqual(unpinned_text_io(self.tree), [])

    def test_ascii_roundtrip_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "evidence.txt"
            p.write_text("plain ascii evidence\n",
                         encoding="utf-8")
            self.assertEqual(p.read_bytes(),
                             b"plain ascii evidence\n")
            self.assertEqual(p.read_text(encoding="utf-8"),
                             "plain ascii evidence\n")

    def test_utf8_survives_ascii_locale(self):
        code = (
            "import tempfile\n"
            "from pathlib import Path\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    p = Path(td) / 'x.txt'\n"
            "    p.write_text('caf\\u00e9 \\u2014 ok',"
            " encoding='utf-8')\n"
            "    assert p.read_text(encoding='utf-8')"
            " == 'caf\\u00e9 \\u2014 ok'\n"
            "    assert p.read_bytes() =="
            " 'caf\\u00e9 \\u2014 ok'.encode('utf-8')\n")
        env = dict(os.environ, LC_ALL="C",
                   PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        r = subprocess.run([sys.executable, "-c", code],
                           capture_output=True, text=True,
                           env=env)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
