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
m=grab('research/work-items/RE-001-node115-external-transaction-forwarding/verify.py',('require', 'call_candidates'))
import types as _t
_sec=dict(name='.text',offset=0,size=-4,address=0x1000)
_img=_t.SimpleNamespace(sections=[_sec],data=b'\xe8'+bytes(15))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'.text bounds'):
   m.call_candidates(_img,0x1005,b'\xe8')
 def test_ok(self):
  _sec['size']=16
  self.assertEqual(m.call_candidates(_img,0x1005,b'\xe8'),[0x1000])
