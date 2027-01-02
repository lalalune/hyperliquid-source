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
m=grab('research/work-items/RE-001-type22-delegates-115/verify.py',"main","check","sha256")
td=tempfile.TemporaryDirectory(); root=Path(td.name); packet=root/'packet'; packet.mkdir()
data=b'x'*16; binp=root/'bin'; binp.write_bytes(data)
m.HERE=packet; m.ROOT=root; m.BIN=binp; m.ARTIFACT=hashlib.sha256(data).hexdigest(); m.FAILURES=[]
sys.modules['export_excerpts']=types.SimpleNamespace(FUNCTIONS={})
sys.modules['census']=types.SimpleNamespace(TARGETS=[],BSS_STRING=0,lea_sites=lambda d,t:[])
records=dict(artifact_sha256=m.ARTIFACT)
sys.modules['gen_records']=types.SimpleNamespace(RECORDS=records)
frames='\n'.join('pc=%016x..%016x'%r for r in [(0x609A740,0x609B6F3),(0x60971C0,0x609755B),(0x609DE80,0x609E29E),(0x5D32A30,0x5D32A51),(0x61D1390,0x61D13DB),(0x61D13E0,0x61D1437),(0x60986B0,0x6098A9C)])
def run(args,**k):
 if '--debug-dump=frames' in args: return types.SimpleNamespace(stdout=frames,returncode=0,stderr='')
 if '-rW' in args: return types.SimpleNamespace(stdout='%016x %016x R_X86_64_RELATIVE 2000\n'%(0x1000,0),returncode=0,stderr='')
 return types.SimpleNamespace(stdout='',returncode=0,stderr='')
m.subprocess=types.SimpleNamespace(run=run)
def build(slot):
 m.FAILURES=[]
 (packet/'literals.tsv').write_text('addr\ttext\tlen\tnote\n')
 (packet/'callers.tsv').write_text('target\tsite\n')
 (packet/'bss-string-lea.tsv').write_text('x\ty\n')
 (packet/'vtables.tsv').write_text('vt\tslot\toff\ttgt\tnote\n%s\t%d\t0\t2000\tn\n'%('1008' if slot<0 else '1000',slot))
 (packet/'records.json').write_text(json.dumps(records))
 lines=[]
 for p in sorted(packet.iterdir()):
  if p.name!='MANIFEST.sha256': lines.append(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name)
 (packet/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
class T(unittest.TestCase):
 def test_bug(self):
  build(-1); m.main(); self.assertIn('vtable slots reproduce',m.FAILURES)
 def test_ok(self):
  build(0); m.main(); self.assertNotIn('vtable slots reproduce',m.FAILURES)
