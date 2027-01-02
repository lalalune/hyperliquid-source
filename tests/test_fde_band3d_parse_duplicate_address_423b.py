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
m=grab('research/work-items/RE-001-node115-fde-band3d-census/verify.py',('parse_disassembly',))
m.ADDRESS_LINE=re.compile(r'^\s*([0-9a-fA-F]+):\s*(.*?)\s*$')
m.HEX_BYTE=re.compile(r'^[0-9a-fA-F]{2}$')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'duplicate disassembly address'):
   m.parse_disassembly('1000: e8 00 call x\n1000: 90 nop\n')
 def test_ok(self):
  self.assertEqual([r['address'] for r in m.parse_disassembly('1000: e8 00 call x\n')],[0x1000])
