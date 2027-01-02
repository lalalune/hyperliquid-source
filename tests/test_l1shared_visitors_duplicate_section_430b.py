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
m=grab('research/work-items/RE-001-node115-l1shared-high-visitors/verify.py',('unlinked', 'literal_va'))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.FIELD=dict(offset=14,width=4,kind=2,addend=-4)
def run(dup):
 data=bytearray(128)
 body=bytearray(25); body[11:14]=bytes.fromhex('488d35'); body[18:]=b'\xba'+struct.pack('<I',2)+b'\xff\xe0'
 data[0:25]=body; data[32:56]=struct.pack('<QQq',14,2,-4); data[64:88]=struct.pack('<IBBHQQ',0,0,0,3,0,0); data[96:98]=b'hi'
 secs=[dict(name='.text.foo',offset=0,size=25),dict(name='.rela.text.foo',offset=32,size=24),dict(name='.symtab',offset=64,size=24),dict(name='.rodata',offset=96,size=2)]
 if dup: secs.append(dict(name='.text.foo',offset=0,size=25))
 m.sections=lambda d: secs
 return m.unlinked(bytes(data),'foo',b'hi')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate section'):
   run(True)
 def test_ok(self):
  self.assertEqual(len(run(False)),25)
