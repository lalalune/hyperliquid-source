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
m=grab('research/work-items/RE-001-node115-foundation-message-init/critical/verify.py',('source_location',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
import tempfile
root=Path(tempfile.mkdtemp());here=root/'a'/'b';here.mkdir(parents=True)
(here/'driver.rs').write_text('x'*12+'load(),\n')
m.HERE=here;m.ROOT=root
NAME=b'a/b/driver.rs'
class O:
 def __init__(self,length,addend):
  self.data={'.loc':struct.pack('<QQII',0,length,1,13),'pathsec':b'XX'+NAME};self.addend=addend
 def operands(self,sec): return [(0,1,self.addend,(None,'pathsec',2))]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'source path bounds'):
   m.source_location(O(len(NAME)+2+len(NAME),-2-len(NAME)),'.loc')
 def test_ok(self):
  self.assertEqual(m.source_location(O(len(NAME),0),'.loc'),['a/b/driver.rs',1,13])
