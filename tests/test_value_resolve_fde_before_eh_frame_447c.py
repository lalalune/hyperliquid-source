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
m=grab('research/work-items/RE-001-value-resolve-store-115/verify.py',"check_fde","check_body","fail")
data=bytearray(0x10000); struct.pack_into('<I',data,0x100,16)
secs=[dict(name='.eh_frame',address=0x1000,offset=0x100,size=0x100,flags=0),dict(name='.text',address=0x5F00000,offset=0x1000,size=0x200000,flags=4)]
state={}
sys.modules['elf_index']=types.SimpleNamespace(sections=lambda d: secs)
sys.modules['fde_extents']=types.SimpleNamespace(eh_frame_records=lambda d,s:(None,[dict(start=0x5F09E90,end=0x5F09EA0,fde=state['fde'],cie=0x1000)]))
m.ROOT='/tmp'
def win(off,length):
 begin=0x1000+0x5F09E90-0x5F00000
 return dict(start=hex(0x5F09E90),end=hex(0x5F09EA0),size_bytes=16,target_body_sha256=hashlib.sha256(bytes(data[begin:begin+16])).hexdigest(),fde_offset=hex(off),fde_length=hex(length),cie_offset='0x0')
class T(unittest.TestCase):
 def test_bug(self):
  state['fde']=0x800; self.assertRaisesRegex(ValueError,'before .eh_frame',lambda:m.check_fde(bytes(data),win(-0x800,0)))
 def test_ok(self):
  state['fde']=0x1000; m.check_fde(bytes(data),win(0,16))
