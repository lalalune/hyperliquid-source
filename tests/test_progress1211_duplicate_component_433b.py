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
m=grab('research/work-items/RE-001-node115-progress-review-2026-12-11/verify.py',('summarize',))
m.GATES=('mapped','built','behavior','identity')
m.SHORT={'supported':'supported','partially_supported':'partial','unsupported':'unsupported','not_claimed':'not claimed'}
def comp(name):
 return {'component':name,'crates':[{'build':'pass','tests':'unit','tests_passed':1,'tests_failed':0}],'gates':{k:{'claimed':False,'assessment':'not_claimed'} for k in m.GATES}}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate component'):
   m.summarize({'components':[comp('storage'),comp('storage')]})
 def test_ok(self):
  s,rows=m.summarize({'components':[comp('storage'),comp('consensus')]})
  self.assertEqual(sorted(rows),['consensus','storage'])
