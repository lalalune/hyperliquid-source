import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(Any=object, struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-002-i11390-sysroot-dec25-w1/verify.py',('resolve',))
class FP:
 @staticmethod
 def check(ok,msg):
  assert ok,msg
m.fp=FP; m.TPOFF32=23; m.plain_resolve=lambda t,w,rel,target: []
R={'offset':0,'kind':23,'symbol':'17LOCAL_PANIC_COUNT','addend':0}
TGT=struct.pack('<i',-0x460)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate thread-local'):
   m.resolve(None,None,[R,dict(R)],TGT)
 def test_ok(self):
  self.assertEqual(m.resolve(None,None,[R],TGT),[{'offset':0,'tls_offset':-0x460}])
