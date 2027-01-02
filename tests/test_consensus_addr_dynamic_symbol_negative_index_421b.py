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
m=grab('research/work-items/RE-001-node115-consensus-address-count-admission/verify.py',('require', 'dynamic_symbol'))
import types as _t
_data=bytes(24)+struct.pack('<IBBHQQ',0,0,0,0,0,0)+b'name\0\0\0\0'
_img=_t.SimpleNamespace(sections=[dict(name='.dynsym',offset=24,size=24),dict(name='.dynstr',offset=48,size=8)],data=_data)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'dynamic symbol index'):
   m.dynamic_symbol(_img,-1<<32)
 def test_ok(self):
  self.assertEqual(m.dynamic_symbol(_img,0)['name'],'name')
