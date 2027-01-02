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
m=grab('research/work-items/RE-001-node115-critical-rules-reload/verify.py',('need', 'Node'))
_node=object.__new__(m.Node)
_node.data=bytes(range(16))
_node.secs=[dict(sh_addr=0x1000,sh_size=16,sh_offset=0)]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'read length'):
   _node.read(0x1000,-1)
 def test_ok(self):
  self.assertEqual(_node.read(0x1002,3),bytes([2,3,4]))
