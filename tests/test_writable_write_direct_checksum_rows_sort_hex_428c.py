import argparse,ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-writable-file-writer-writedirectwithchecksum-115/census.py',"main")

def run_main(m,out,sites):
    td=tempfile.mkdtemp(); binp=Path(td)/"bin"; binp.write_bytes(b"artifact")
    m.BIN=binp; m._bin_path=lambda: binp
    m.ARTIFACT_SHA256=hashlib.sha256(b"artifact").hexdigest()
    m.TARGETS={"0x2000":"target"}
    m.load_text=lambda:(0x900,0,b"\x00"*0x2000)
    m.load_fdes=lambda:{0x900:0x2000}
    m.raw_scan=lambda va,text: iter(sites)
    m.validate=lambda *a: types.SimpleNamespace(mnemonic="call",op_str="0x2000")
    m.fde_containing=lambda fdes,starts,va:(0x900,0x2000)
    old=sys.argv; sys.argv=["census.py","--out",str(out)]
    try: return m.main()
    finally: sys.argv=old
class T(unittest.TestCase):
 def test_bug(self):
  out=Path(tempfile.mkdtemp())
  self.assertEqual(run_main(m,out,[(0x1000,"call",0x2000),(0x999,"call",0x2000)]),0)
  sites=[l.split("\t")[3] for l in (out/"callers.tsv").read_text().splitlines()[1:]]
  self.assertEqual(sites,["0x999","0x1000"])
