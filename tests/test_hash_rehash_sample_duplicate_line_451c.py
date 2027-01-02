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
m=grab('research/work-items/RE-001-hash-rehash-115/verify.py',"fail","main")

td=tempfile.TemporaryDirectory();root=Path(td.name);packet=root/'packet';packet.mkdir();(root/'provenance').mkdir()
(root/'bin').write_bytes(b'\x90BIN');(packet/'a.txt').write_text('hello');(packet/'frames.txt').write_text('')
(packet/'window-5f0e520.objdump.txt').write_text('')
sha=hashlib.sha256(b'\x90BIN').hexdigest();good=hashlib.sha256(b'hello').hexdigest()
cen={'direct_calls':[],'tail_jumps':[],'qword_hits_file_offsets':[],'relative_slots':[]}
state={}
def write_records(c=None): (packet/'records.json').write_text(json.dumps({'window':{'artifact_sha256':sha},'census':c or cen}))
write_records()
def write_prov(files=None): (root/'provenance'/'artifacts.json').write_text(json.dumps({'files':files or [{'path':'artifacts/node/115/hl-node','sha256':sha}]}))
write_prov()
(packet/'MANIFEST.sha256').write_text(good+'  a.txt\n')
m.ROOT=str(root);m.HERE=str(packet);m.BIN='bin';m.DIGEST=sha;m.SAMPLES={}
def run(cmd,**kw):
 s=str(cmd)
 if 'census' in s: out=state.get('census','direct calls: (none)\ntail jumps: (none)\nqword hits (file offsets): (none)\nRELATIVE slots: (none)\n')
 elif 'test_' in s: return types.SimpleNamespace(returncode=0,stdout=state.get('test_out','passed'),stderr='')
 elif '--dwarf=frames' in s: out=state.get('frames','')
 else: out=state.get('excerpt','')
 return types.SimpleNamespace(returncode=0,stdout=out,stderr='')
m.subprocess=types.SimpleNamespace(run=run)

m.SAMPLES={0x1000:'90'}
class T(unittest.TestCase):
 def test_bug(self):
  state['excerpt']=' 1000:\t90 \tnop\n 1000:\tc3 \tret\n'; (packet/'window-5f0e520.objdump.txt').write_text(state['excerpt']); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  state['excerpt']=' 1000:\t90 \tnop\n'; (packet/'window-5f0e520.objdump.txt').write_text(state['excerpt']); self.assertEqual(m.main(),0)
