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
m=grab('research/work-items/RE-001-node115-gated-byte-consume/verify.py',('main',))
import tempfile,types
def make(entry,escape):
 root=Path(tempfile.mkdtemp()); here=root/'pkt'; here.mkdir()
 (root/'escape.txt').write_text('secret')
 (here/'records.json').write_text('{}\n')
 target=root/'target.bin'; target.write_bytes(b'x')
 digest=hashlib.sha256((root/'escape.txt').read_bytes() if escape else b'{}\n').hexdigest()
 (here/'MANIFEST.sha256').write_text(digest+'  '+entry+'\n')
 m.HERE=here; m.ROOT=root
 m.binding=types.SimpleNamespace(FILES=(entry,),TARGET=target,extract=lambda data:{})
 class CM:
  def __enter__(self): return b'x'
  def __exit__(self,*a): return False
 m.mmap=types.SimpleNamespace(mmap=lambda f,n,access=None:CM(),ACCESS_READ=1)
class T(unittest.TestCase):
 def test_bug(self):
  make('../escape.txt',True)
  with self.assertRaisesRegex(ValueError,'manifest whitelist'):
   m.main()
 def test_ok(self):
  make('records.json',False)
  m.main()
