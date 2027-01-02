import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x,types=types,tempfile=tempfile,HERE=Path('/nonexistent'),ROOT=Path('/nonexistent'))
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
REQ="lambda v,msg: (_ for _ in ()).throw(ValueError(msg)) if not v else None"
m=grab('research/work-items/RE-001-node115-vector-storage-walk/verify.py',"offsets")
td=tempfile.TemporaryDirectory(); root=Path(td.name); (root/'artifacts/node/115').mkdir(parents=True)
(root/'artifacts/node/115/hl-node').write_bytes(bytes(1000))
m.ROOT=root; m.sha256=hashlib.sha256; m.TARGET=hashlib.sha256(bytes(1000)).hexdigest()
m.ADDRESS=0x5D5E220; m.END=0x5D5E5C1
m.X86_OP_REG=1; m.X86_OP_MEM=2; m.X86_REG_RBX=3; m.X86_REG_RBP=4; m.X86_REG_RDI=5
m.fde_extents=lambda data:(None,[dict(start=m.ADDRESS,end=m.END,section='.text')])
m.sections=lambda data:[dict(name='.text',offset=0,address=m.ADDRESS)]
def make(dup):
 ins=[]
 for i in range(20):
  dest=types.SimpleNamespace(type=1,reg=4 if i in (3,4) else 5)
  src=types.SimpleNamespace(type=2,mem=types.SimpleNamespace(base=3,disp=0 if dup else i*8))
  ins.append(types.SimpleNamespace(address=0x5D5E240+i,size=1,mnemonic='mov',op_str='',operands=[dest,src]))
 for at,mn,imm in [(0x5D5E560,'add',0x3F0),(0x5D5E5A0,'add',0x3F0),(0x5D5E573,'jne',0x5D5E240),(0x5D5E5AA,'jne',0x5D5E240),(0x5D5E580,'je',0x5D5E5B8),(0x5D5E594,'jmp',0x63F0D80)]:
  ops=[types.SimpleNamespace(reg=3),types.SimpleNamespace(imm=imm)] if mn=='add' else [types.SimpleNamespace(imm=imm)]
  ins.append(types.SimpleNamespace(address=at,size=1,mnemonic=mn,op_str='',operands=ops))
 ins.append(types.SimpleNamespace(address=0x5D5E582,size=1,mnemonic='mov',op_str='rsi, qword ptr [r13 + 0x10]',operands=[]))
 ins.append(types.SimpleNamespace(address=0x5D5E589,size=1,mnemonic='sub',op_str='rsi, rbx',operands=[]))
 ins[0].size=(m.END-m.ADDRESS)-sum(i.size for i in ins)+ins[0].size
 class Cs:
  detail=False
  def disasm(self,code,addr): return ins
 m.capstone=types.SimpleNamespace(Cs=lambda *a:Cs(),CS_ARCH_X86=0,CS_MODE_64=0,__version__='test')
 return m.offsets()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,"duplicate field"): make(True)
 def test_ok(self):
  self.assertEqual(len(make(False)),20)
