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
m=grab('research/work-items/RE-001-holder-teardown-511b0-115/verify.py',"fail","main")

td=tempfile.TemporaryDirectory();root=Path(td.name);packet=root/'packet';packet.mkdir();(root/'provenance').mkdir()
(root/'bin').write_bytes(b'\x90BIN');(packet/'a.txt').write_text('hello');(packet/'frames.txt').write_text('')
sha=hashlib.sha256(b'\x90BIN').hexdigest();good=hashlib.sha256(b'hello').hexdigest();empty=hashlib.sha256(b'').hexdigest()
(root/'provenance'/'artifacts.json').write_text(json.dumps({'files':[{'sha256':sha}]}))
(packet/'records.json').write_text(json.dumps({'routine':{'address':'0x5d511b0'},'consumers':{'direct_calls':16,'tail_jumps':0}}))
rec=hashlib.sha256((packet/'records.json').read_bytes()).hexdigest()
def write_manifest(dup=False):
 lines=[good+'  a.txt',empty+'  frames.txt',rec+'  records.json']
 if dup: lines.append(good+'  a.txt')
 (packet/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
write_manifest()
m.ROOT=root;m.PACKET=packet;m.BIN=root/'bin';m.DIGEST=sha;m.EXCERPTS={};m.EXEC=[];m.EXPECTED_SITES={};m.EXPECTED_RELOCS={}
def run(cmd,**kw):
 if 'export_excerpts' in str(cmd): (Path(cmd[2])/'frames.txt').write_text('')
 return types.SimpleNamespace(returncode=0,stdout='',stderr='')
m.subprocess=types.SimpleNamespace(run=run)
class Loader:
 def exec_module(self,mod):
  mod.empty_holder=lambda:{}
  mod.teardown_holder=lambda h:[('call',mod.PHASE2_DTOR,0x1111),('delete',0x1111,0xD20),('call',mod.TAIL_DTOR,0x2222),('delete',0x2222,0x10)]
  mod.PHASE2_DTOR=1;mod.TAIL_DTOR=2
m.importlib=types.SimpleNamespace(util=types.SimpleNamespace(spec_from_file_location=lambda n,p:types.SimpleNamespace(loader=Loader()),module_from_spec=lambda spec:types.SimpleNamespace()))
class T(unittest.TestCase):
 def test_bug(self):
  write_manifest(dup=True); self.assertRaises(SystemExit,m.main); write_manifest()
 def test_ok(self):
  write_manifest(); m.main()
