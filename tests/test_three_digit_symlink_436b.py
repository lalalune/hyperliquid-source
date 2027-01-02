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
m=grab('research/work-items/RE-001-node115-three-digit-decimal/verify.py',('verify',))
import tempfile
def packet(symlink):
 td=tempfile.TemporaryDirectory(); root=Path(td.name)
 for n in ('README.md','records.json','verify.py'): (root/n).write_text('x-'+n)
 if symlink:
  outside=root.parent/(root.name+'-outside'); outside.write_text('x-README.md')
  (root/'README.md').unlink(); (root/'README.md').symlink_to(outside)
 lines=''.join(f"{hashlib.sha256((root/n).read_bytes()).hexdigest()}  {n}\n" for n in ('README.md','records.json','verify.py'))
 (root/'MANIFEST.sha256').write_text(lines)
 m.HERE=root; m.FILES=('README.md','records.json','verify.py'); return td
class T(unittest.TestCase):
 def test_bug(self):
  td=packet(True)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.verify()
 def test_ok(self):
  td=packet(False); m.verify()
