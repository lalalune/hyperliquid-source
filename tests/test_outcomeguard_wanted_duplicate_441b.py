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
m=grab('research/work-items/RE-004-outcome-token-guard-115/verify.py',('objects',))
m.VA=1
m.SPEC={1:[(0,2,'.rodata.',10),(0,2,'.rodata.',20)],10:[],20:[]}
m.MESSAGES={}
m.extract=lambda e,name:(b'body',[{'symbol':'dup'},{'symbol':'dup'}],None,None)
class _Sec:
 name='.text.8validate17h'
 def data(s): return b''
class _E:
 def __init__(s,stream): pass
 def iter_sections(s): return [_Sec()]
 def get_section_by_name(s,n): return None if n=='.gcc_except_table.dup' else _Sec()
m.ELFFile=_E
import contextlib
class _Obj:
 def open(s,mode): return contextlib.nullcontext()
class _Dir:
 def glob(s,pat): return [_Obj()]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError):
   m.objects(_Dir())
 def test_ok(self):
  m.SPEC={1:[(0,2,'.rodata.',10)],10:[]}
  m.extract=lambda e,name:(b'body',[{'symbol':'dup'}],None,None)
  self.assertEqual(sorted(m.objects(_Dir())),[1,10])
