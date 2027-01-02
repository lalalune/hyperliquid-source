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
m=grab('research/work-items/RE-001-node115-progress-review-2026-11-09/verify.py',('need', 'sections'))
def elf(names):
 strs=b'\0'+b'\0'.join(n.encode() for n in names)+b'\0'
 offs=[];p=1
 for n in names: offs.append(p);p+=len(n)+1
 data=bytearray(64+64*(len(names)+1)+len(strs))
 data[:6]=b'\x7fELF\x02\x01';struct.pack_into('<H',data,18,62)
 struct.pack_into('<Q',data,40,64);struct.pack_into('<HHH',data,58,64,len(names)+1,len(names))
 for i,o in enumerate(offs): struct.pack_into('<I',data,64+64*i,o)
 so=64+64*len(names);struct.pack_into('<I',data,so,0);struct.pack_into('<Q',data,so+24,64+64*(len(names)+1));struct.pack_into('<Q',data,so+32,len(strs))
 data[64+64*(len(names)+1):]=strs
 return bytes(data)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate section'):
   m.sections(elf(['.text','.text']))
 def test_ok(self):
  self.assertIn('.text',m.sections(elf(['.text','.data'])))
