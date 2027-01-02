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
m=grab('research/work-items/RE-001-node115-four-slot-exchange/verify.py',('main',))
import tempfile
def make(bad):
 d=Path(tempfile.mkdtemp())
 for n in ('README.md','records.json','verify.py'): (d/n).write_text(n)
 if bad: (d/'MANIFEST.sha256').write_text('not-a-manifest-line\n')
 else: (d/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((d/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in ('README.md','records.json','verify.py')))
 m.HERE=d; m.ROOT=d; m.FILES={'README.md','records.json','verify.py','MANIFEST.sha256'}
 m.sys=sys; m.tempfile=tempfile
 class SP:
  @staticmethod
  def run(cmd,check=True): Path(cmd[-1],'records.json').write_bytes((d/'records.json').read_bytes())
 m.subprocess=SP
class T(unittest.TestCase):
 def test_bug(self):
  make(True)
  with self.assertRaisesRegex(ValueError,'manifest entry mismatch'):
   m.main()
 def test_ok(self):
  make(False)
  m.main()
