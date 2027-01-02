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
m=grab('research/work-items/RE-001-node115-bridge-writers-dec27/verify.py',('check', 'rows'))
import tempfile as _tf
_td=Path(_tf.mkdtemp());(_td/'dup.tsv').write_text('a\ta\n1\t2\n');(_td/'ok.tsv').write_text('a\tb\n1\t2\n')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate TSV header'):
   m.rows(_td/'dup.tsv')
 def test_ok(self):
  self.assertEqual(m.rows(_td/'ok.tsv'),[{'a':'1','b':'2'}])
