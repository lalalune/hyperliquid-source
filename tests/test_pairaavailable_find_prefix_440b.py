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
m=grab('research/work-items/RE-004-pair-available-115/verify.py',('find',))
class _E:
 def __init__(s,stream): pass
 def get_section_by_name(s,n):
  return object() if n in ('available','.text.available') else None
m.ELFFile=_E
m.extract=lambda e,name:(b'body',[],None,None)
import contextlib
class _Obj:
 def open(s,mode): return contextlib.nullcontext()
class _Dir:
 def glob(s,pat): return [_Obj()]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.find(_Dir(),'available')
 def test_ok(self):
  self.assertEqual(m.find(_Dir(),'.text.available')[0],'.text.available')
