"""Ascii-splitlines tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18.

str.splitlines() also breaks on VT, FF, FS/GS/RS, NEL and
U+2028/U+2029, so evidence text containing those bytes gains
phantom lines and line numbers/counts shift versus the original.
_split_ascii_lines() splits only on LF (CRLF/CR normalised).
Positive controls: ordinary LF/CRLF/CR text, empty input,
trailing newlines and keepends match splitlines() exactly.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"

def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    ns = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_split_ascii_lines":
            exec(compile(ast.Module(body=[node], type_ignores=[]), "<helper>", "exec"), ns)
    return ns["_split_ascii_lines"]

class AsciiSplitlinesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")
    def test_no_bare_splitlines_remains(self):
        tree = ast.parse(self.source)
        bad = []
        for n in ast.walk(tree):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "splitlines"
                    and not isinstance(n.func.value, ast.Constant)
                    and not (isinstance(n.func.value, ast.Name)
                             and n.func.value.id == "__doc__")):
                bad.append(n.lineno)
        self.assertEqual(bad, [])
    def test_unicode_breaks_do_not_split(self):
        for ch in ("\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\u0085", "\u2028", "\u2029"):
            text = "mov" + ch + "%r13,%rdi\nret"
            self.assertEqual(self.fn(text), ["mov" + ch + "%r13,%rdi", "ret"], repr(ch))
            self.assertEqual(len(text.splitlines()), 3, repr(ch))
    def test_ascii_behaviour_unchanged(self):
        for text in ("", "a", "a\n", "a\nb", "a\r\nb\rc", "\n\n", "a\n\nb\n"):
            self.assertEqual(self.fn(text), text.splitlines(), repr(text))
            self.assertEqual(self.fn(text, True), text.splitlines(True), repr(text))
            self.assertEqual(self.fn(text, keepends=True), text.splitlines(True), repr(text))
    def test_bytes_input(self):
        self.assertEqual(self.fn(b"a\x0cb\nc"), [b"a\x0cb", b"c"])
        self.assertEqual(self.fn(b"a\r\nb", True), [b"a\r\n", b"b"])

if __name__ == "__main__":
    unittest.main()
