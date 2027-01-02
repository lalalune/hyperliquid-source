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
m=grab('research/work-items/RE-001-node115-crit-msg-state-configure/verify.py',('require', 'check_obligations'))
class _Img:
 def get(self,va,n): return bytes.fromhex('01020300')
_base=dict(va='0x1000',end='0x1004',bytes='01020300',target='0x1004',rel_size=1,rel_offset=3)
_obl={'x':dict(_base)}
m.obligations=lambda:_obl
class T(unittest.TestCase):
 def test_bug(self):
  _obl['x']=dict(_base,rel_offset=99)
  with self.assertRaisesRegex(ValueError,'relocation offset'):
   m.check_obligations(_Img())
 def test_ok(self):
  _obl['x']=dict(_base)
  self.assertIsNone(m.check_obligations(_Img()))
