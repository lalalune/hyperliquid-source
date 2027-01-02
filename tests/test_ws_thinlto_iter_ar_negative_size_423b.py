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
m=grab('research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census/verify.py',('iter_ar_elfs',))
import tempfile
def _ar(field,payload):
 hdr=bytearray(b' '*60); hdr[48:58]=field.ljust(10); f=Path(tempfile.mktemp()); f.write_bytes(b'!<arch>\n'+bytes(hdr)+payload); return f
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'archive member size'):
   list(m.iter_ar_elfs(_ar(b'-5',b'12345')))
 def test_ok(self):
  self.assertEqual(list(m.iter_ar_elfs(_ar(b'8',b'\x7fELF1234'))),[b'\x7fELF1234'])
