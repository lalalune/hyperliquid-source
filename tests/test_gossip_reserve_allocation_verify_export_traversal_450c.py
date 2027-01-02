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
m=grab('research/work-items/RE-001-gossip-report-reserve-allocation-dispatch-115/verify.py',"binding_check","verify")
def req(cond,msg):
 if not cond: raise ValueError(msg)
class Img:
 def __init__(self,b): self.b=b;self.ss=[dict(name='.rela.dyn',offset=0,size=24)]
 def offset(self,a,n=0): return a
entry=struct.pack('<QQq',0x1000,8,7)
rawb=bytearray(entry+b'\x00'*64);rawb[0x40]=0x90;raw=bytes(rawb)
td=tempfile.TemporaryDirectory();packet=Path(td.name)/'packet';packet.mkdir()
state={}
def reset():
 state['exports']={'a.txt':'hello'}
 state['record']=dict(relocation_writers=[dict(slot='1000',rela_file_offset='0')],imports=[dict(name='imp',rela_file_offset='0')],owners=[dict(length=4,instructions=2)])
 state['scope']=dict(pins=[dict(va='40',bytes='90',name='pin1')],data_pins=[])
 (packet/'a.txt').write_text('hello');sync()
def sync(): (packet/'records.json').write_text(json.dumps(state['record']))
reset()
def collect(b,full=False):
 if b!=raw: raise ValueError('wrong capture')
 return state['record'],state['exports']
def obligations(im,only=None):
 if im.b[0x40]!=0x90: raise ValueError('changed obligation: pin1')
 return state['scope']
def imports(im):
 if im.b[8]!=8: raise ValueError('changed import')
 return []
m.c=types.SimpleNamespace(require=req,BINDINGS={0x1000:7},TARGET=types.SimpleNamespace(read_bytes=lambda:raw),Image=Img,collect=collect,obligations=obligations,imports=imports,PACKET=packet,SHA='abc')
class T(unittest.TestCase):
 def test_bug(self):
  reset(); state['exports']={'../secret.txt':'hello'}; (packet.parent/'secret.txt').write_text('hello'); self.assertRaisesRegex(ValueError,'escapes packet',m.verify)
 def test_ok(self):
  reset(); self.assertEqual(m.verify()['retained_records_equal'],True)
