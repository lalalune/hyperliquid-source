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
m=grab('research/work-items/RE-002-i11391-llvm-knob-pairs/verify.py',('load',))
class L:
 def exec_module(self,mod): mod.loaded=True
class S: loader=L()
class U:
 @staticmethod
 def spec_from_file_location(name,path): return S()
 @staticmethod
 def module_from_spec(spec):
  import types; return types.SimpleNamespace(loader=None)
class IL: util=U
m.importlib=IL; m.HERE=Path('/tmp/pkt')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'invalid module'):
   m.load('../evil')
 def test_ok(self):
  self.assertTrue(m.load('knobs').loaded)
