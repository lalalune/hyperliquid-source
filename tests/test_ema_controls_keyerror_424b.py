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
m=grab('research/work-items/RE-001-node115-foundation-ema/verify.py',('controls',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class _Im:
 blob=bytearray(64)
 def offset(self,a): return 0
_im=_Im()
class T(unittest.TestCase):
 def test_bug(self):
  def _check(im): raise KeyError('slot')
  m.check=_check
  m.controls(_im)
  self.assertEqual(bytes(_im.blob),bytes(64))
 def test_ok(self):
  _whys=iter(['caller','cutoff','cutoff','cutoff','interval','maximum','GOT','constant','GOT','GOT','FMA3','FMA4','ordered zero','ordered zero','assertion','update'])
  def _check2(im): raise ValueError(next(_whys))
  m.check=_check2
  m.controls(_im)
