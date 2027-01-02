import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-node115-branch-call-edges-3aa8840/verify.py',('sha256', 'fde_evidence'))
_d=bytearray(256);struct.pack_into('<I',_d,0x80,4);_data=bytes(_d);_text=dict(address=0x1000,size=0x100,offset=0)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'FDE record outside'):
   m.fde_evidence(_data,_text,dict(start=0x1000,end=0x1010,fde=9999,cie=0))
 def test_ok(self):
  self.assertEqual(len(m.fde_evidence(_data,_text,dict(start=0x1000,end=0x1010,fde=0x80,cie=0))[1]),16)
