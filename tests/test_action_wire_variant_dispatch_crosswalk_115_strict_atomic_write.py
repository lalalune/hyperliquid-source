import ast
import os
import stat
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/action_wire_variant_dispatch_crosswalk_115.py"


def _load_helpers():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    wanted = {"_atomic_write_text", "_atomic_write_bytes"}
    nodes = [n for n in tree.body
             if isinstance(n, ast.FunctionDef) and n.name in wanted]
    assert len(nodes) == 2, [n.name for n in nodes]
    ns = {"os": os, "tempfile": tempfile}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TOOL), "exec"), ns)
    return src, ns["_atomic_write_text"], ns["_atomic_write_bytes"]


class StrictAtomicWriteTest(unittest.TestCase):
    def test_no_direct_truncating_writes_remain(self):
        src, _, _ = _load_helpers()
        tree = ast.parse(src)
        direct = [n for n in ast.walk(tree)
                  if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute)
                  and n.func.attr in ("write_text", "write_bytes")]
        self.assertEqual(direct, [])
        self.assertIn("os.replace(temporary, path)", src)

    def test_positive_controls_identical_output(self):
        _, write_text, write_bytes = _load_helpers()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = root / "evidence.json"
            n = write_text(p, '{"a": 1}\n', encoding="ascii", newline="")
            self.assertEqual(n, len('{"a": 1}\n'))
            self.assertEqual(p.read_bytes(), b'{"a": 1}\n')
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o644)
            q = root / "blob.bin"
            self.assertEqual(write_bytes(q, b"\x00\xff"), 2)
            self.assertEqual(q.read_bytes(), b"\x00\xff")
            # overwrite replaces content, preserves existing mode
            p.chmod(0o640)
            write_text(p, "new\n", encoding="ascii", newline="")
            self.assertEqual(p.read_bytes(), b"new\n")
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o640)
            self.assertEqual(sorted(x.name for x in root.iterdir()),
                             ["blob.bin", "evidence.json"])

    def test_failed_write_preserves_previous_file(self):
        _, write_text, _ = _load_helpers()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "evidence.txt"
            p.write_bytes(b"previous good evidence\n")
            # Lone surrogate cannot encode as ascii: fails mid-write.
            with self.assertRaises(UnicodeEncodeError):
                write_text(p, "partial \ud800 tail", encoding="ascii")
            self.assertEqual(p.read_bytes(), b"previous good evidence\n")
            self.assertEqual([x.name for x in Path(td).iterdir()],
                             ["evidence.txt"])

    def test_old_form_truncates_on_failure(self):
        # Counterexample: the replaced form destroys the old file.
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "evidence.txt"
            p.write_bytes(b"previous good evidence\n")
            with self.assertRaises(UnicodeEncodeError):
                p.write_text("partial \ud800 tail", encoding="ascii")
            self.assertNotEqual(p.read_bytes(), b"previous good evidence\n")


if __name__ == "__main__":
    unittest.main()
