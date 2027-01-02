import argparse,ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-log-reader-read-more-115/census.py',"fde_containing")
class T(unittest.TestCase):
 def test_bug(self):
  f={0x1000:0x1100,0x1080:0x1090}
  self.assertEqual(m.fde_containing(f,sorted(f),0x10a0),(0x1000,0x1100))
 def test_ok(self):
  f={0x1000:0x1100}
  self.assertEqual(m.fde_containing(f,[0x1000],0x1050),(0x1000,0x1100))
  self.assertIsNone(m.fde_containing(f,[0x1000],0x1200))
