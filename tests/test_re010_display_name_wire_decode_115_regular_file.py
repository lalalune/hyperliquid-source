"""Regular packet-file tests for re010-display-name-wire-decode-115.

Path.is_file() follows symlinks, so a symlinked packet entry would
be hashed/read as packet content while its bytes live outside the
packet. _regular_packet_file() rejects symlinks outright.
Positive controls: a real regular file returns True and missing
paths/directories return False, exactly like is_file().
"""
import ast, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re010_display_name_wire_decode_115.py"

def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    ns = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_regular_packet_file":
            exec(compile(ast.Module(body=[node], type_ignores=[]), "<helper>", "exec"), ns)
    return ns["_regular_packet_file"]

class RegularPacketFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")
    def test_no_bare_is_file_remains(self):
        tree = ast.parse(self.source)
        bad = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call)
               and isinstance(n.func, ast.Attribute) and n.func.attr == "is_file"
               and not (isinstance(n.func.value, ast.Name) and n.func.value.id == "path"
                        and False)]
        # the helper itself is the only allowed is_file() call
        self.assertEqual(len(bad), 1, bad)
    def test_regular_missing_and_dir(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "evidence.json"; p.write_text("{}")
            self.assertTrue(self.fn(p))
            self.assertFalse(self.fn(Path(d) / "missing.json"))
            self.assertFalse(self.fn(Path(d)))
    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "outside.json"; outside.write_text("{}")
            packet = Path(d) / "packet"; packet.mkdir()
            link = packet / "evidence.json"; link.symlink_to(outside)
            self.assertTrue(link.is_file())  # old behaviour: silently follows
            with self.assertRaises(ValueError):
                self.fn(link)

if __name__ == "__main__":
    unittest.main()
