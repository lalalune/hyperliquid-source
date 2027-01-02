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
m=grab('research/work-items/RE-001-i11363-jemalloc-descriptors-register/verify.py',"require","verify_all")

target=b'TARGET';compiled=b'COMPILED'
m.EXPECTED_TARGET_SHA=hashlib.sha256(target).hexdigest()
m.sections=lambda b:[{'name':'.data.rel.ro','offset':0,'size':0,'address':0},{'name':'.rela.dyn','offset':0,'size':0,'address':0}]
m.byte_progress=types.SimpleNamespace(compare_data=lambda *a:{'raw_equal':True,'relocation_qualified':True})
def doc(recs): return {'target_sha256':hashlib.sha256(target).hexdigest(),'compiled_bin_sha256':hashlib.sha256(compiled).hexdigest(),'records':recs}
rec={'address':0,'size':4,'source_offset':0,'sha256':hashlib.sha256(compiled[:4]).hexdigest(),'relocations':[]}
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(ValueError,'no descriptor',lambda:m.verify_all(target,compiled,doc([])))
 def test_ok(self):
  self.assertEqual(m.verify_all(target,compiled,doc([rec]))['objects'],1)
