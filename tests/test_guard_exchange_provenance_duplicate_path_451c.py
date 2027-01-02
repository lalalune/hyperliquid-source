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
m=grab('research/work-items/RE-001-guard-exchange-c700-115/verify.py',"fail","main")

td=tempfile.TemporaryDirectory();root=Path(td.name);packet=root/'packet';packet.mkdir();(root/'provenance').mkdir()
(root/'bin').write_bytes(b'BIN');(packet/'a.txt').write_text('hello');(packet/'frames.txt').write_text('');(packet/'records.json').write_text(json.dumps({'census':{}}))
good=hashlib.sha256(b'hello').hexdigest();sha=hashlib.sha256(b'BIN').hexdigest()
(packet/'MANIFEST.sha256').write_text(good+'  a.txt\n')
m.REPO_ROOT=root;m.PACKET_DIR=packet;m.BINARY=root/'bin';m.SHA256=sha
m.WINDOWS=[];m.SAMPLES={};m.GATE_SAMPLES={};m.CALL_SITES={};m.TAIL_SITES={};m.EXPECTED_CENSUS={};m.EXPECTED_FRAMES=[]
def run(cmd,**kw):
 out=json.dumps({}) if 'census' in str(cmd) else 'ALL TESTS PASSED'
 return types.SimpleNamespace(returncode=0,stdout=out,stderr='')
m.subprocess=types.SimpleNamespace(run=run)
def setup(files): (root/'provenance'/'artifacts.json').write_text(json.dumps({'files':files}))
class T(unittest.TestCase):
 def test_bug(self):
  setup([{'path':'artifacts/node/115/hl-node','sha256':'0'*64},{'path':'artifacts/node/115/hl-node','sha256':sha}]); self.assertEqual(m.main(),1)
 def test_ok(self):
  setup([{'path':'artifacts/node/115/hl-node','sha256':sha}]); self.assertEqual(m.main(),0)
