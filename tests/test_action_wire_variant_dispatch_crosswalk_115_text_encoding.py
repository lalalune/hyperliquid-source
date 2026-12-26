"""Exact text-encoding tests for action-wire-variant-dispatch-crosswalk-115.

The tool did text-mode packet IO without an explicit encoding (and text
writes without an explicit newline), so the codec was whatever the process
locale said -- ascii under LC_ALL=C, cp1252 on a stock Windows install --
and "\n" was translated to os.linesep on write.  These tests pin the
hardened behaviour: every text-IO site names encoding="utf-8" (an existing
explicit choice is preserved) and every text write names newline="\n",
well-formed packet text round-trips byte-identically (positive control),
and the explicit calls keep working under a C locale where the bare calls
raise UnicodeEncodeError/UnicodeDecodeError on non-ascii packet text.
"""
import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / 'action_wire_variant_dispatch_crosswalk_115.py'
TEXT_MODES = {"r", "w", "a", "x", "r+", "w+", "a+", "x+", "rt", "wt", "at",
              "xt", "r+t", "w+t", "a+t", "x+t", "tr", "tw", "ta", "tx"}


def bare_sites(tree):
    bad = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        kw = {k.arg for k in n.keywords if k.arg}
        f = n.func
        if isinstance(f, ast.Attribute):
            if f.attr == "read_text" and not n.args and "encoding" not in kw:
                bad.append(("read_text", n.lineno))
            elif f.attr == "write_text":
                if len(n.args) < 2 and "encoding" not in kw:
                    bad.append(("write_text-encoding", n.lineno))
                if len(n.args) < 4 and "newline" not in kw:
                    bad.append(("write_text-newline", n.lineno))
            elif f.attr == "open":
                recv = f.value.id if isinstance(f.value, ast.Name) else None
                if recv == "os":
                    continue
                if recv in ("gzip", "io", "codecs"):
                    mode = n.args[1].value if len(n.args) > 1 and \
                        isinstance(n.args[1], ast.Constant) else None
                    if mode and "b" not in mode and "encoding" not in kw \
                            and len(n.args) < 4:
                        bad.append((recv + ".open", n.lineno))
                    continue
                mode = n.args[0].value if n.args and \
                    isinstance(n.args[0], ast.Constant) else "r"
                if isinstance(mode, str) and mode in TEXT_MODES:
                    if len(n.args) < 3 and "encoding" not in kw:
                        bad.append(("Path.open-encoding", n.lineno))
                    if any(c in mode for c in "wax+") and len(n.args) < 5 \
                            and "newline" not in kw:
                        bad.append(("Path.open-newline", n.lineno))
        elif isinstance(f, ast.Name) and f.id == "open":
            mode = n.args[1].value if len(n.args) > 1 and \
                isinstance(n.args[1], ast.Constant) else "r"
            if isinstance(mode, str) and mode in TEXT_MODES:
                if len(n.args) < 4 and "encoding" not in kw:
                    bad.append(("open-encoding", n.lineno))
                if any(c in mode for c in "wax+") and len(n.args) < 6 \
                        and "newline" not in kw:
                    bad.append(("open-newline", n.lineno))
    return bad


class TextEncodingTests(unittest.TestCase):
    def test_no_bare_text_io_sites_remain(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(bare_sites(tree), [])

    def test_packet_text_round_trips_byte_identically(self):
        text = "name\tcount\ncaf\u00e9\t7\nplain\t3\n"
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "packet.tsv"
            p.write_text(text, encoding="utf-8", newline="\n")
            self.assertEqual(p.read_bytes(), text.encode("utf-8"))
            self.assertNotIn(b"\r\n", p.read_bytes())
            self.assertEqual(p.read_text(encoding="utf-8"), text)
            with open(p, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            self.assertEqual(p.read_bytes(), text.encode("utf-8"))
            with open(p, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text)

    def test_explicit_encoding_survives_c_locale(self):
        script = (
            "import json, locale, tempfile\n"
            "from pathlib import Path\n"
            "text = 'caf\\u00e9 \\u2014 census\\n'\n"
            "d = tempfile.mkdtemp()\n"
            "p = Path(d) / 'packet.txt'\n"
            "bare = 'ok'\n"
            "try:\n"
            "    p.write_text(text)\n"
            "    bare = 'ok' if p.read_bytes() == text.encode('utf-8') "
            "else 'mangled'\n"
            "except (UnicodeEncodeError, UnicodeDecodeError):\n"
            "    bare = 'raised'\n"
            "p.write_text(text, encoding='utf-8', newline='\\n')\n"
            "ok = p.read_bytes() == text.encode('utf-8') and "
            "p.read_text(encoding='utf-8') == text\n"
            "print(json.dumps({'preferred': "
            "locale.getpreferredencoding(False), 'bare': bare, "
            "'explicit_ok': ok}))\n"
        )
        env = dict(os.environ, LC_ALL="C", PYTHONUTF8="0",
                   PYTHONCOERCECLOCALE="0")
        out = subprocess.run([sys.executable, "-c", script], env=env,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        result = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertTrue(result["explicit_ok"], result)
        if "ascii" in result["preferred"].lower() or \
                "ansi_x3" in result["preferred"].lower():
            # Under an ascii locale the bare call the tool used to make
            # cannot represent non-ascii packet text at all.
            self.assertEqual(result["bare"], "raised", result)


if __name__ == "__main__":
    unittest.main()
