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
m=grab('research/work-items/RE-001-node115-median-rate-bucket-run/verify.py',('imported', 'section'))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
def run(n):
 data=bytearray(256)
 struct.pack_into('<QQq',data,0,0x5000,(1<<32)|6,0)
 if n>1: struct.pack_into('<QQq',data,24,0x5000,(2<<32)|6,0)
 struct.pack_into('<I',data,128+24,1); struct.pack_into('<I',data,128+48,8)
 data[192:208]=b'\x00memcpy\x00memcmp\x00'
 class Node:
  sections=[dict(name='.rela.dyn',offset=0,size=24*n),dict(name='.dynsym',offset=128,size=72),dict(name='.dynstr',offset=192,size=16)]
 Node.data=bytes(data)
 return m.imported(Node(),0x5000)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate import slot'):
   run(2)
 def test_ok(self):
  self.assertEqual(run(1),'memcpy')
