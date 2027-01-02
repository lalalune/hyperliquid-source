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
m=grab('research/work-items/RE-004-node115-solvency-byte-match/verify.py',('parse_sections',))
class SP:
 out=''
 @staticmethod
 def check_output(cmd,text=True): return SP.out
m.subprocess=SP
class T(unittest.TestCase):
 def test_bug(self):
  SP.out='  [ 1] .text PROGBITS 00001000 001000 000010\n  [ 1] .data PROGBITS 00002000 002000 000010\n'
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.parse_sections(Path('x'))
 def test_ok(self):
  SP.out='  [ 1] .text PROGBITS 00001000 001000 000010\n'
  self.assertEqual(m.parse_sections(Path('x'))[1][0],'.text')
