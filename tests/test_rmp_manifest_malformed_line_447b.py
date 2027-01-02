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
m=grab('research/work-items/RE-004-i3908-assets-rmp-serializers-wave3/verify.py',('check_manifest',))
def req(c,msg):
 if not c: raise ValueError(msg)
m.require=req
import tempfile
m.sha256_bytes=lambda b:'d'
def make(lines):
 d=Path(tempfile.mkdtemp())
 for i in range(6): (d/('f%d'%i)).write_bytes(b'x')
 (d/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
 m.MANIFEST_PATH=d/'MANIFEST.sha256'; m.PACKET_DIR=d
class T(unittest.TestCase):
 def test_bug(self):
  make(['onlydigest']+['d f%d'%i for i in range(5)])
  with self.assertRaisesRegex(ValueError,'Manifest line malformed'):
   m.check_manifest()
 def test_ok(self):
  make(['d f%d'%i for i in range(6)])
  m.check_manifest()
