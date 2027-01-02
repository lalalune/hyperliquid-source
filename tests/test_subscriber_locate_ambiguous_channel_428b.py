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
m=grab('research/work-items/RE-001-node115-foundation-subscriber-channel/verify.py',('locate',))
NAME='drop_in_place$LT$tokio..sync..mpsc..chan..Chan bounded..Semaphore'
class Im:
 def __init__(self,n): self.functions={0x1000+i*0x1000:(NAME,4) for i in range(n)}
 def body(self,pc): return b'xxxx'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'one bounded channel drop'):
   m.locate(Im(2))
 def test_ok(self):
  self.assertEqual(m.locate(Im(1)),0x1000)
