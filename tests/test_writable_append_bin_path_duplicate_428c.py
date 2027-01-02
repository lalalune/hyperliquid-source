import argparse,ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-writable-file-writer-append-115/census.py',"_bin_path")
class T(unittest.TestCase):
 def test_bug(self):
  td=tempfile.mkdtemp(); p=Path(td)/"bin"; p.write_bytes(b"x")
  m.BIN_WORK=p; m.BIN_LFS=p; m.ARTIFACT_SHA256="0"*64
  calls=[]; real=open
  m.__dict__["open"]=lambda *a,**k:(calls.append(a),real(*a,**k))[1]
  with self.assertRaises(RuntimeError): m._bin_path()
  self.assertEqual(len(calls),1)
 def test_ok(self):
  td=tempfile.mkdtemp(); p=Path(td)/"bin"; p.write_bytes(b"x")
  m.BIN_WORK=p; m.BIN_LFS=p; m.ARTIFACT_SHA256=hashlib.sha256(b"x").hexdigest()
  self.assertEqual(m._bin_path(),p)
