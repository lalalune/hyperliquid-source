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
m=grab('research/work-items/RE-001-group-stamp-115/verify.py',"check","main")

td=tempfile.TemporaryDirectory();root=Path(td.name);packet=root/'packet';packet.mkdir()
(root/'bin').write_bytes(b'BIN');(root/'outside.txt').write_text('hello');(packet/'a.txt').write_text('hello')
good=hashlib.sha256(b'hello').hexdigest()
(packet/'records.json').write_text(json.dumps({'windows':{'predicate':{},'maximum':{},'caller':{}}}))
m.ROOT=root;m.PACKET=packet;m.BIN=root/'bin';m.DIGEST=hashlib.sha256(b'BIN').hexdigest();m.WINDOWS={};m.GATE={}
def co(cmd,**kw):
 return json.dumps({'predicate':{'direct_calls':['0x5f52d1a','0x5f6c5cd','0x5f6c704']},'maximum':{'direct_calls':['0x5f6c71c']},'caller':{'direct_calls':['0x5eeaa6f'],'tail_jumps':['0x5d8ce6f']}}) if 'census' in str(cmd) else 'tests passed'
m.subprocess=types.SimpleNamespace(check_output=co)
def setup(manifest): (packet/'MANIFEST.sha256').write_text(manifest)
class T(unittest.TestCase):
 def test_bug(self):
  setup(good+'  ../outside.txt\n'); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  setup(good+'  a.txt\n'); self.assertEqual(m.main(),0)
