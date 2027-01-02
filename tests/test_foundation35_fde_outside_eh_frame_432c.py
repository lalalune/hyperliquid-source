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
m=grab('research/work-items/RE-001-node115-part-foundation-35-proof/verify.py',"fde","require")
class Sec:
 def __init__(self,addr,data): self.addr=addr; self._d=data
 def __getitem__(self,k): return self.addr
 def data(self): return self._d
def elf():
 frame=bytearray(128); frame[20:33]=bytes.fromhex('00000000017a5200017810011b')
 struct.pack_into('<IIiI',frame,48,12,36,0x2000-0x1038,1)
 secs={'.eh_frame':Sec(0x1000,bytes(frame)),'.text':Sec(0x2000,b"\x90")}
 return types.SimpleNamespace(get_section_by_name=lambda n:secs[n])
m.md=types.SimpleNamespace(disasm=lambda b,a:[types.SimpleNamespace(address=a,size=1)])
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"outside"): m.fde(elf(),0x900,0x2000,1)
 def test_ok(self):
  body,ins=m.fde(elf(),0x1030,0x2000,1); self.assertEqual(body,b"\x90")
