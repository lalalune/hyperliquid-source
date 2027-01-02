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
REQ="lambda v,msg: (_ for _ in ()).throw(ValueError(msg)) if not v else None"
SRC=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/'research/work-items/RE-001-node115-tree-key-search/verify.py')
def run(link):
 td=tempfile.TemporaryDirectory(); root=Path(td.name); pkt=root/'pkt'; pkt.mkdir()
 (pkt/'README.md').write_text('readme\n'); (pkt/'verify.py').write_text(Path(SRC).read_text())
 if link:
  (root/'outside.json').write_text('{}\n'); (pkt/'records.json').symlink_to(root/'outside.json')
 else:
  (pkt/'records.json').write_text('{}\n')
 lines=['%s  %s' % (hashlib.sha256((pkt/n).read_bytes()).hexdigest(), n) for n in ('README.md','records.json','verify.py')]
 (pkt/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
 r=subprocess.run([sys.executable,str(pkt/'verify.py')],capture_output=True,text=True)
 return td,r
class T(unittest.TestCase):
 def test_bug(self):
  td,r=run(True); self.addCleanup(td.cleanup)
  self.assertNotEqual(r.returncode,0,r.stdout+r.stderr)
 def test_ok(self):
  td,r=run(False); self.addCleanup(td.cleanup)
  self.assertEqual(r.returncode,0,r.stdout+r.stderr)
