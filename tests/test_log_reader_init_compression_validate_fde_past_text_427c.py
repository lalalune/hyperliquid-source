import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-log-reader-init-compression-115/census.py',"validate","fde_containing")
import sys,types
class Insn:
 def __init__(s,address,mnemonic,op_str): s.address,s.mnemonic,s.op_str=address,mnemonic,op_str
class FakeCs:
 def __init__(s,*a): s.detail=False
 def disasm(s,code,addr): return [Insn(addr,"call","0x2000")]
fake=types.ModuleType("capstone"); fake.Cs=FakeCs; fake.CS_ARCH_X86=1; fake.CS_MODE_64=2
sys.modules["capstone"]=fake
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(RuntimeError,"past .text"):
   m.validate(0x1000,b"\x90"*0x100,{0x1000:0x2000},[0x1000],0x1000,"call",0x2000)
 def test_ok(self):
  self.assertIsNotNone(m.validate(0x1000,b"\x90"*0x100,{0x1000:0x1100},[0x1000],0x1000,"call",0x2000))
