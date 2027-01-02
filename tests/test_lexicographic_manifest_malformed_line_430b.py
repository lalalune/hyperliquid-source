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
m=grab('research/work-items/RE-001-node115-lexicographic-window/verify.py',('main',))
import tempfile
class Bind:
 TARGET=None
 analyze=staticmethod(lambda t:{})
m.bind=Bind
def run(bad):
 d=Path(tempfile.mkdtemp())
 (d/'README.md').write_text('r'); (d/'records.json').write_text('{}\n'); (d/'verify.py').write_text('v')
 if bad: (d/'MANIFEST.sha256').write_text('garbage\n')
 else: (d/'MANIFEST.sha256').write_text(''.join(hashlib.sha256((d/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in ('README.md','records.json','verify.py')))
 m.HERE=d; return m.main()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'manifest line'):
   run(True)
 def test_ok(self):
  run(False)
