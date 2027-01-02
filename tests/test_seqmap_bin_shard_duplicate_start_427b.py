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
m=grab('research/work-items/RE-001-node115-foundation-seqmap-bin-visitors/verify.py',('shard',))
m.REL='rel'
def win(start): return dict(id=f'w-{start:x}',label='l',component='foundation',start=start,end=start+8,target_body_sha256='t',body_offset=0,body_sha256='b',source_kind='k')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate window start'):
   m.shard({'windows':[win(0x1000),win(0x1000)]})
 def test_ok(self):
  self.assertEqual(len(m.shard({'windows':[win(0x1000),win(0x2000)]})['windows']),2)
