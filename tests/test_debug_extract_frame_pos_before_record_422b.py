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
m=grab('research/work-items/RE-001-node115-debug-formatter-bindings/verify.py',('require', 'extract_frame'))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
import types as _t
_bad=_t.SimpleNamespace(data={'.eh_frame':bytes(64),'sc':b'1234'},operands=lambda sec:[(4,2,0,(0,'sc',0))])
_d=bytearray(64)
struct.pack_into('<I',_d,0,4)
struct.pack_into('<IIII',_d,8,16,12,0,4)
_good=_t.SimpleNamespace(data={'.eh_frame':bytes(_d),'sc':b'1234'},operands=lambda sec:[(16,2,0,(0,'sc',0))])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'compiler FDE position'):
   m.extract_frame(_bad,'sc')
 def test_ok(self):
  self.assertEqual(m.extract_frame(_good,'sc')['fde'],bytes(_d[8:28]).hex())
