import argparse,ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-log-reader-read-physical-record-115/census.py',"validate","fde_containing")
def stub(op):
    insn=types.SimpleNamespace(address=0x1010,mnemonic="call",op_str=op,size=5)
    class Cs:
        def __init__(self,*a): self.detail=False
        def disasm(self,code,addr): return [insn]
    sys.modules["capstone"]=types.SimpleNamespace(Cs=Cs,CS_ARCH_X86=1,CS_MODE_64=2)
    return insn
class T(unittest.TestCase):
 def test_bug(self):
  stub("0x9999")
  self.assertIsNone(m.validate(0x1000,b"\x00"*0x100,{0x1000:0x1100},[0x1000],0x1010,"call",0x2000))
 def test_ok(self):
  insn=stub("0x2000")
  self.assertIs(m.validate(0x1000,b"\x00"*0x100,{0x1000:0x1100},[0x1000],0x1010,"call",0x2000),insn)
