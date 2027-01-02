import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-zstd-stream-methods-115/census.py',"raw_scan")
class T(unittest.TestCase):
 def test_bug(self):
  sites=list(m.raw_scan(0x1000,b"\x4c\x8d\x05\x00\x00\x00\x00"))
  self.assertEqual(sites,[(0x1000,"lea",0x1007)])
 def test_ok(self):
  sites=list(m.raw_scan(0x1000,b"\x48\x8d\x05\x00\x00\x00\x00"))
  self.assertEqual(sites,[(0x1000,"lea",0x1007)])
