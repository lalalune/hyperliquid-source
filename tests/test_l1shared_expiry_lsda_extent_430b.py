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
m=grab('research/work-items/RE-001-node115-l1shared-low-expiry-unwind/verify.py',('lsda_raw',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
class Img:
 data=b'\xff\x9b\x02'+bytes(10); fdes={0x1000:{'lsda':0x2000}}
 def at(self,va): return 0
def run(count):
 class U:
  uleb=staticmethod(lambda data,i:(count,i+1))
 m.u=U; return m.lsda_raw(Img(),0x1000)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'LSDA extent'):
   run(100)
 def test_ok(self):
  self.assertEqual(run(2),Img.data[:5].hex())
