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
m=grab('research/work-items/RE-001-node115-evm-archive-checkpoint-intersection/verify.py',('require', 'Image', 'dynamic_symbol'))
_secs=[dict(name='.dynsym',type=11,address=0,size=24,offset=24),dict(name='.dynstr',type=3,address=0,size=8,offset=48)]
m.sections=lambda data:_secs
_d=bytearray(64); struct.pack_into('<IBBHQQ',_d,24,1,18,0,0,0,0); _d[48:56]=b'\0abc\0\0\0\0'
_img=m.Image(bytes(_d))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'dynamic symbol index'):
   m.dynamic_symbol(_img,(-1<<32)|6)
 def test_ok(self):
  self.assertEqual(m.dynamic_symbol(_img,6)['name'],'abc')
