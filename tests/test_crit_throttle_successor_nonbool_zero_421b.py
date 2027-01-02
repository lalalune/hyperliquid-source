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
m=grab('research/work-items/RE-001-node115-critical-message-repeat-throttle/downstream/verify.py',('successor',))
import types as _t
_ins=_t.SimpleNamespace(mnemonic='je',operands=[_t.SimpleNamespace(imm=0x2000)],address=0x1000,size=2)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'zero flag'):
   m.successor(_ins,'yes')
 def test_ok(self):
  self.assertEqual(m.successor(_ins,True),0x2000)
  self.assertEqual(m.successor(_ins,False),0x1002)
