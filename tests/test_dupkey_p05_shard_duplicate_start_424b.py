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
m=grab('research/work-items/RE-001-node115-foundation-dupkey-visitors-p05/verify.py',('shard',))
m.LAYOUT={0x1000:'layout'}
m.REL='rel'
def _w():
 return dict(start=0x1000,end=0x1010,body_sha256='a'*64,target_body_sha256='b'*64,deserializer='serde_json',call_site=0x2000,offset=0,length=16,raw_equal_bytes=16,relocations=[])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate window start'):
   m.shard(dict(windows=[_w(),_w()]))
 def test_ok(self):
  out=m.shard(dict(windows=[_w()]))
  self.assertEqual(len(out['windows']),1)
  self.assertTrue(out['windows'][0]['id'].endswith('-1000'))
