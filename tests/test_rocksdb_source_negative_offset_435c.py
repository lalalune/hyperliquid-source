import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x,types=types,tempfile=tempfile)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
REQ="lambda v,msg: (_ for _ in ()).throw(ValueError(msg)) if not v else None"
m=grab('research/work-items/RE-001-node115-rocksdb-level-access/verify.py',"source_bodies")
m.sha256=hashlib.sha256; m.NODE='nodehash'; m.TOTAL=0x3000
def fixture(offset):
 td=tempfile.TemporaryDirectory(); root=Path(td.name); m.HERE=root/'packet'; m.HERE.mkdir()
 for name,recs in (('rocksdb-snappy-source-link',[dict(start=0x2000,offset=offset,end=0x2002,sha256=hashlib.sha256(b'AB').hexdigest(),builds=[dict(symbol='sym')])]),('rocksdb-snappy-text-tail',[])):
  d=root/('RE-002-node115-'+name); d.mkdir()
  (d/'linked-comparison.json').write_text(json.dumps(dict(target_sha256='nodehash',records=recs)))
  (d/'linked-code.bin').write_bytes(b'ABCD')
 d=root/'RE-002-node115-vendor-census'; d.mkdir()
 (d/'census.json').write_text(json.dumps(dict(target=dict(sha256='nodehash'),records=[dict(start=0x3000,raw_equal=True,relocations=[],source_offset=0,end=0x3002,source_body_sha256=hashlib.sha256(b'XY').hexdigest(),symbol='total')])))
 (d/'bodies.bin').write_bytes(b'XY')
 return td
class T(unittest.TestCase):
 def test_bug(self):
  td=fixture(-4); self.addCleanup(td.cleanup)
  with self.assertRaisesRegex(AssertionError,"negative record offset"): m.source_bodies({0x2000,0x3000})
 def test_ok(self):
  td=fixture(0); self.addCleanup(td.cleanup)
  self.assertEqual(m.source_bodies({0x2000,0x3000})[0x2000],('sym',b'AB'))
