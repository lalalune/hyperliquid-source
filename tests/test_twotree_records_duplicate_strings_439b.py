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
m=grab('research/work-items/RE-001-two-tree-destructor-115/verify.py',('check_records', 'fail'))
class _F:
 def __init__(s,files,path=''): s.files=files; s.path=path
 def __truediv__(s,n): return _F(s.files,(s.path+'/'+str(n)).strip('/'))
 def read_text(s): return s.files[s.path]
 def read_bytes(s): return s.files[s.path]
def _setup(strings):
 rec={'task':'RE-001','artifact_sha256':'abc','routine':{'address':'0x5d50170','fde':'0x5d50170..0x5d503f5'},'census':{'direct_call_count':36,'tail_jump_count':1},'field_order':{'trees':['0x288','0x258'],'strings':strings}}
 m.PACKET=_F({'records.json':json.dumps(rec)}); m.DIGEST='abc'
class T(unittest.TestCase):
 def test_bug(self):
  _setup(['s']*12)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.check_records()
 def test_ok(self):
  _setup(['s%d'%i for i in range(12)]); m.check_records()
