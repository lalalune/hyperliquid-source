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
m=grab('research/work-items/RE-001-shared-table-resize-115/verify.py',"main","fail")

td=tempfile.TemporaryDirectory(); base=Path(td.name); here=base/'packet'; here.mkdir(); (base/'provenance').mkdir()
data=b'\x90\x90\x90\x90'; (base/'bin').write_bytes(data)
m.ROOT=str(base); m.HERE=str(here); m.BIN='bin'; m.DIGEST=hashlib.sha256(data).hexdigest()
m.EXCERPTS=[('window-5f0b420.objdump.txt','0x5f0b420','0x5f0b5d2')]; m.SAMPLES={}
RECORDS=dict(window=dict(artifact_sha256=m.DIGEST),census={'direct_calls':[],'tail_jumps':[],'qword_hits_file_offsets':[],'relative_slots':[]})
(base/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=[dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)])))
census_text=['target 0x5f0b420\n  direct calls: (none)\n  tail jumps: (none)\n  qword hits (file offsets): (none)\n  RELATIVE slots: (none)\n']
def build(extra_rows=()):
 files={'frames.txt':'pc=1..2\n','records.json':json.dumps(RECORDS),'window-5f0b420.objdump.txt':'excerpt\n'}
 for n,c in files.items(): (here/n).write_text(c)
 rows=[f"{hashlib.sha256((here/n).read_bytes()).hexdigest()}  {n}" for n in sorted(files)]
 (here/'MANIFEST.sha256').write_text('\n'.join(list(extra_rows)+rows)+'\n')
def run(cmd,*a,**k):
 s=' '.join(str(x) for x in cmd)
 if 'census.py' in s: return types.SimpleNamespace(stdout=census_text[0],returncode=0)
 if '--dwarf=frames' in s: return types.SimpleNamespace(stdout=(here/'frames.txt').read_text(),returncode=0)
 if 'objdump' in s: return types.SimpleNamespace(stdout=(here/'window-5f0b420.objdump.txt').read_text(),returncode=0)
 return types.SimpleNamespace(stdout='ok 0 failed',returncode=0)
m.subprocess=types.SimpleNamespace(run=run)
build()

census_text[0]='direct calls: (none)\ntail jumps: (none)\nqword hits (file offsets): (none)\nRELATIVE slots: (none)\n'
(base/'outside.txt').write_text('x')
class T(unittest.TestCase):
 def test_bug(self):
  build(extra_rows=[hashlib.sha256(b'x').hexdigest()+'  ../outside.txt']); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  build(); m.main()
