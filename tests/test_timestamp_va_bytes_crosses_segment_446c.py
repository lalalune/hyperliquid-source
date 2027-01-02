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
m=grab('research/work-items/RE-001-timestamp-guard-8810-115/verify.py',"va_bytes","fail")
def elf(filesz=0x80,memsz=0x80,phentsize=56):
 data=bytearray(0x100); struct.pack_into('<Q',data,0x20,0x40); struct.pack_into('<HH',data,0x36,phentsize,1)
 struct.pack_into('<IIQQQQQQ',data,0x40,1,5,0x80,0x1000,0x1000,filesz,memsz,0x1000); return bytes(data)
td=tempfile.TemporaryDirectory(); p=Path(td.name)/'bin'; p.write_bytes(elf()); m.BINARY=p
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(AssertionError,'crosses segment',lambda:m.va_bytes(0x107e,4))
 def test_ok(self):
  self.assertEqual(len(m.va_bytes(0x107e,2)),2)
