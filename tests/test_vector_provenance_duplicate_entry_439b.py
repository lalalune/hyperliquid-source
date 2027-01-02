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
m=grab('research/work-items/RE-001-vector-destructor-5d5e220-115/verify.py',('check_digest', 'fail'))
class _F:
 def __init__(s,files,path=''): s.files=files; s.path=path
 def __truediv__(s,n): return _F(s.files,(s.path+'/'+str(n)).strip('/'))
 def read_text(s): return s.files[s.path]
 def read_bytes(s): return s.files[s.path]
_DIG=hashlib.sha256(b'abc').hexdigest()
def _setup(dup):
 ents=[{'path':'artifacts/node/115/hl-node','sha256':_DIG}]
 if dup: ents.append({'path':'artifacts/node/115/hl-node','sha256':'0'*64})
 m.BINARY=_F({'bin':b'abc'},'bin'); m.ROOT=_F({'provenance/artifacts.json':json.dumps({'files':ents})}); m.DIGEST=_DIG
class T(unittest.TestCase):
 def test_bug(self):
  _setup(True)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.check_digest()
 def test_ok(self):
  _setup(False); m.check_digest()
