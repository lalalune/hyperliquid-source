import argparse,ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-log-writer-add-compression-type-record-115/census.py',"load_text")
def setup(n):
    td=tempfile.mkdtemp(); p=Path(td)/"bin"; p.write_bytes(b"\x00"*n); m.BIN=p
    m.subprocess=types.SimpleNamespace(check_output=lambda cmd: b" [13] .text PROGBITS 00001000 000100 000200 00 AX 0 0 16\n")
class T(unittest.TestCase):
 def test_bug(self):
  setup(0x150)
  with self.assertRaises(RuntimeError): m.load_text()
 def test_ok(self):
  setup(0x300)
  va,off,text=m.load_text(); self.assertEqual((va,off,len(text)),(0x1000,0x100,0x200))
