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
m=grab('research/work-items/RE-001-node115-bole-legs-usdc-5a090d0-2d27720/verify.py',('va_to_offset',))
_secs={'a':dict(address=0x1000,size=0x100,offset=0),'b':dict(address=0x2000,size=0x100,offset=0x400)}
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.va_to_offset(_secs,0x1010),0x10)
 def test_ok(self):
  self.assertEqual(m.va_to_offset(_secs,0x2010),0x410)
