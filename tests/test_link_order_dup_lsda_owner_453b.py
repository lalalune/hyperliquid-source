import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(Any=object, struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-002-i11391-link-input-order/verify.py',('first_lsda_owner', 'require'))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'duplicate LSDA'):
   m.first_lsda_owner({'a':{'lsda':0x100},'b':{'lsda':0x100}})
 def test_ok(self):
  self.assertEqual(m.first_lsda_owner({'a':{'lsda':0x200},'b':{'lsda':0x100},'c':{'lsda':None}}),(0x100,'b'))
