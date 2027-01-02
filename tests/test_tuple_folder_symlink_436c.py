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
m=grab('research/work-items/RE-001-node115-tuple-threshold/verify.py',"verify_manifest")
m.LOCAL=frozenset({'README.md','records.json','verify.py'})
m.EXTERNAL=frozenset({'../../../tools/node115_tuple_threshold.py','../../../tests/test_node115_tuple_threshold.py','../../../tools/elf_index.py','../../../tools/fde_extents.py'})
def fixture():
 td=tempfile.TemporaryDirectory(); root=Path(td.name); pkt=root/'pkt'; pkt.mkdir()
 files={}
 for n in m.LOCAL: files[n]=pkt/n
 for rel in m.EXTERNAL: files[rel]=root/rel[9:]
 for rel,p in files.items():
  p.parent.mkdir(parents=True,exist_ok=True); p.write_text(rel+'\n')
 lines=['%s  %s' % (hashlib.sha256(files[rel].read_bytes()).hexdigest(), rel) for rel in sorted(files)]
 (pkt/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
 link=root/'link'; link.symlink_to(pkt,target_is_directory=True)
 return td,root,pkt,link
class T(unittest.TestCase):
 def test_bug(self):
  td,root,pkt,link=fixture(); self.addCleanup(td.cleanup)
  with self.assertRaisesRegex(ValueError,"folder is a symlink"): m.verify_manifest(link,root)
 def test_ok(self):
  td,root,pkt,link=fixture(); self.addCleanup(td.cleanup)
  m.verify_manifest(pkt,root)
