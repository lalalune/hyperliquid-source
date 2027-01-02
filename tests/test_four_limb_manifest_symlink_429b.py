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
m=grab('research/work-items/RE-001-node115-four-limb-carry/verify.py',('main',))
import tempfile, mmap
m.mmap=mmap
def make(link):
 d=Path(tempfile.mkdtemp()); out=Path(tempfile.mkdtemp())
 (out/'evil.md').write_text('readme')
 if link: (d/'README.md').symlink_to(out/'evil.md')
 else: (d/'README.md').write_text('readme')
 digest=hashlib.sha256(b'readme').hexdigest()
 (d/'MANIFEST.sha256').write_text(digest+'  README.md\n')
 (d/'records.json').write_text('{}\n')
 tgt=d/'target.bin'; tgt.write_bytes(b'x'*16)
 class B:
  FILES=('README.md',); TARGET=tgt
  extract=staticmethod(lambda data: {})
 m.HERE=d; m.ROOT=d; m.binding=B
class T(unittest.TestCase):
 def test_bug(self):
  make(True)
  with self.assertRaisesRegex(ValueError,'manifest file'):
   m.main()
 def test_ok(self):
  make(False)
  m.main()
