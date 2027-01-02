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
m=grab('research/work-items/RE-001-allocate-115/verify.py',"main","fail")
td=tempfile.TemporaryDirectory(); root=Path(td.name); here=root/'packet'; here.mkdir(); (root/'provenance').mkdir()
data=b'x'; (root/'bin').write_bytes(data); digest=hashlib.sha256(data).hexdigest()
m.ROOT=str(root); m.HERE=str(here); m.BIN='bin'; m.DIGEST=digest; m.EXCERPTS=[]; m.SAMPLES={}
(root/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=[dict(path='artifacts/node/115/hl-node',sha256=digest)])))
(here/'records.json').write_text(json.dumps(dict(artifact_sha256=digest,census=dict(main=dict(direct_calls=[],tail_jumps=[],qword_hits_file_offsets=[],relative_slots=[])))))
(here/'frames.txt').write_text('')
def run(args,**k):
 if 'census.py' in str(args): return types.SimpleNamespace(stdout='target 0x5f11c40\n  direct calls: (none)\n  tail jumps: (none)\n  qword hits (file offsets): (none)\n  RELATIVE slots: (none)\n',returncode=0)
 return types.SimpleNamespace(stdout='0 failed',returncode=0)
m.subprocess=types.SimpleNamespace(run=run)
class T(unittest.TestCase):
 def test_bug(self):
  (here/'MANIFEST.sha256').write_text('onlyonefield\n'); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  (here/'MANIFEST.sha256').write_text(''); self.assertEqual(m.main(),0)
