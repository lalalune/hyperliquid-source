import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-return-tag-family-c142-c149/verify.py',"objdump_bytes")
class T(unittest.TestCase):
 def run_rows(self,text):
  td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
  m.OBJ=Path(td.name)/"x.txt"; m.OBJ.write_text(text); return m.objdump_bytes()
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,"overlapping"):
   self.run_rows(" 1000: 53 90 \tpush\n 1001: c3 \tret\n")
 def test_ok(self):
  self.assertEqual(self.run_rows(" 1000: 53 \tpush\n 1001: c3 \tret\n"),{0x1000:b"S",0x1001:b"\xc3"})
