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
m=grab('research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02/verify.py',('shard',))
m.REL='pkt'
def win(start,end):
 return dict(id='w',label='l',component='foundation',start=start,end=end,target_body_sha256='t',source_kind='k',body_offset=0,body_sha256='b',relocations=[])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'window extent'):
   m.shard({'windows':[win(0x2000,0x1000)]})
 def test_ok(self):
  self.assertEqual(m.shard({'windows':[win(0x1000,0x1010)]})['windows'][0]['source']['length'],16)
