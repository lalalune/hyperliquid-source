import ast
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def bare_sites(tree):
    sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        kws = {k.arg for k in node.keywords}
        if any(k.arg is None for k in node.keywords):
            continue
        if isinstance(func, ast.Name) and func.id == "open":
            if "encoding" in kws or len(node.args) >= 4:
                continue
            mode = None
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) \
                    and isinstance(node.args[1].value, str):
                mode = node.args[1].value
            elif "mode" in kws:
                kw = [k for k in node.keywords if k.arg == "mode"][0]
                if isinstance(kw.value, ast.Constant) \
                        and isinstance(kw.value.value, str):
                    mode = kw.value.value
            elif len(node.args) == 1 and "mode" not in kws:
                mode = "r"
            if mode is not None and "b" not in mode:
                sites.append(node)
        elif isinstance(func, ast.Attribute) and func.attr == "read_text":
            if "encoding" not in kws and len(node.args) == 0:
                sites.append(node)
        elif isinstance(func, ast.Attribute) and func.attr == "write_text":
            if "encoding" not in kws and len(node.args) <= 1:
                sites.append(node)
    return sites


class StrictTextEncodingTest(unittest.TestCase):
    def test_no_bare_text_io_site_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(bare_sites(tree), [])

    def test_utf8_roundtrip_positive_control(self):
        # Defect shown: open()/read_text()/write_text() without an
        # encoding use the locale-preferred encoding, so the same
        # evidence text decodes differently (or fails) under a
        # non-UTF-8 locale. Pinning utf-8 makes bytes stable.
        text = "caf\u00e9 \u2014 \u00b5\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            doc = root / "evidence.txt"
            doc.write_text(text, encoding="utf-8")
            self.assertEqual(doc.read_bytes(), text.encode("utf-8"))
            self.assertEqual(doc.read_text(encoding="utf-8"), text)
            with open(doc, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text)
            other = root / "other.txt"
            with open(other, "w", encoding="utf-8") as fh:
                fh.write(text)
            self.assertEqual(other.read_bytes(), text.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
