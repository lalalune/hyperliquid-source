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
m=grab('research/work-items/RE-001-spinlock-aggregate-115/verify.py',"main","fail")
td=tempfile.TemporaryDirectory(); base=Path(td.name); packet=base/'packet'; packet.mkdir()
(base/'work').mkdir(); (base/'provenance').mkdir(); data=b'\x90'*16; (base/'work'/'hl-node-115.bin').write_bytes(data)
m.ROOT=str(base); m.HERE=str(packet); m.BIN='work/hl-node-115.bin'; m.DIGEST=hashlib.sha256(data).hexdigest(); m.SAMPLES={}
(base/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=[dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)])))
(packet/'records.json').write_text(json.dumps(dict(window=dict(artifact_sha256=m.DIGEST),census=dict(direct_calls=[],tail_jumps=[],qword_hits_file_offsets=[],relative_slots=[]))))
(packet/'a.txt').write_text('x'); (packet/'MANIFEST.sha256').write_text(hashlib.sha256(b'x').hexdigest()+'  a.txt\n')
(packet/'window-5f0e2d0.objdump.txt').write_text(''); (packet/'frames.txt').write_text('')
state={}
def run(cmd,*a,**k):
 s=' '.join(str(x) for x in cmd)
 if 'census.py' in s: return types.SimpleNamespace(stdout=state['census'],returncode=0)
 return types.SimpleNamespace(stdout='',returncode=0)
m.subprocess=types.SimpleNamespace(run=run)
GOOD='direct calls: (none)\ntail jumps: (none)\nqword hits (file offsets): (none)\nRELATIVE slots: (none)\n'
class T(unittest.TestCase):
 def test_bug(self):
  state['census']=GOOD+'direct calls: 0xdead\n'; self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  state['census']=GOOD; self.assertEqual(m.main(),0)
