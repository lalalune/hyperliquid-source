import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-systemclock-wrapper-vtable-115/verify.py',('parse_instructions',))
m.INSTR_RE=re.compile(r'^\s+([0-9a-f]+):\t([0-9a-f ]*?)\t(.*)$')
m.CONT_RE=re.compile(r'^\s+([0-9a-f]+):\t([0-9a-f ]+?)\s*$')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.parse_instructions(' 100:\t53\tpush\n 999:\tc3\n')
 def test_ok(self):
  self.assertEqual(m.parse_instructions(' 100:\t53\tpush\n 101:\tc3\n'),{0x100:'53c3'})
