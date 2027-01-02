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
m=grab('research/work-items/RE-001-guard-release-5f0b5e0-115/verify.py',"fail","main")

td=tempfile.TemporaryDirectory();root=Path(td.name);packet=root/'packet';packet.mkdir();(root/'provenance').mkdir()
(root/'bin').write_bytes(b'BIN');(packet/'a.txt').write_text('hello');(packet/'frames.txt').write_text('')
sha=hashlib.sha256(b'BIN').hexdigest();good=hashlib.sha256(b'hello').hexdigest()
(root/'provenance'/'artifacts.json').write_text(json.dumps({'files':[{'path':'artifacts/node/115/hl-node','sha256':sha}]}))
(packet/'records.json').write_text(json.dumps({'artifact_sha256':sha,'census':{'main':{'direct_calls':[],'tail_jumps':[],'qword_hits_file_offsets':[],'relative_slots':[]}}}))
m.ROOT=str(root);m.HERE=str(packet);m.BIN='bin';m.DIGEST=sha;m.EXCERPTS=[];m.SAMPLES={}
def run(cmd,**kw):
 s=str(cmd)
 out=('target 0x5f0b5e0\n  direct calls: (none)\n  tail jumps: (none)\n  qword hits (file offsets): (none)\n  RELATIVE slots: (none)\n' if 'census' in s else '0 failed' if 'test_' in s else '')
 return types.SimpleNamespace(returncode=0,stdout=out,stderr='')
m.subprocess=types.SimpleNamespace(run=run)
def setup(manifest): (packet/'MANIFEST.sha256').write_text(manifest)
class T(unittest.TestCase):
 def test_bug(self):
  setup(good+'  a.txt extra\n'); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  setup(good+'  a.txt\n'); self.assertEqual(m.main(),0)
