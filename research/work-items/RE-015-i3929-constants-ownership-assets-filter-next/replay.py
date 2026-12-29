#!/usr/bin/env python3
"""MIT. Static #115 evidence plus independent Rust tests; no captured execution."""
import hashlib,io,json,platform,re,subprocess,sys,tempfile
from pathlib import Path
import capstone
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3];P=Path(__file__).resolve().parent
sys.dont_write_bytecode=True;sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x37c1d50;B=0x37c1efc
EXPECT='''
37c1d61 lea r15, [rsi + 8]
37c1d65 lea r12, [rsi + 0x18]
37c1d69 mov rax, qword ptr [rsi]
37c1d6c cmp rax, 2
37c1d70 jne 0x37c1e43
37c1d76 mov rdx, qword ptr [r14 + 8]
37c1d7a mov rax, qword ptr [r14 + 0x10]
37c1d83 cmp rdx, rax
37c1d86 je 0x37c1db0
37c1d88 lea rdi, [rdx + 0x48]
37c1d8c mov qword ptr [r15], rdi
37c1d8f test rdx, rdx
37c1d92 je 0x37c1ee5
37c1d98 cmp qword ptr [rdx + 0x18], 0
37c1d9d jne 0x37c1de0
37c1db0 movups xmm0, xmmword ptr [r12]
37c1db5 movups xmmword ptr [r15], xmm0
37c1db9 mov qword ptr [r14 + 0x18], rdx
37c1dbd mov qword ptr [r14 + 0x20], rax
37c1dc9 cmp rdx, rax
37c1dcc je 0x37c1ee5
37c1dd2 lea rdi, [rdx + 0x48]
37c1dd6 mov qword ptr [r15], rdi
37c1dd9 cmp qword ptr [rdx + 0x18], 0
37c1dde je 0x37c1d80
37c1de0 mov rsi, qword ptr [rdx]
37c1de3 mov ecx, dword ptr [rdx + 8]
37c1e09 cmp ecx, 2
37c1e0c je 0x37c1d80
37c1e17 movups xmmword ptr [rbx + 0x38], xmm0
37c1e29 movups xmmword ptr [rbx + 0x2c], xmm2
37c1e2d movups xmmword ptr [rbx + 0x1c], xmm1
37c1e31 movups xmmword ptr [rbx + 0xc], xmm0
37c1e35 mov qword ptr [rbx], rsi
37c1e43 cmp rax, 2
37c1e47 jne 0x37c1e90
37c1e51 cmp rax, rcx
37c1e54 jne 0x37c1e71
37c1e5b movups xmmword ptr [r15], xmm0
37c1e5f mov qword ptr [r14 + 0x18], rax
37c1e63 mov qword ptr [r14 + 0x20], rcx
37c1e6f je 0x37c1eda
37c1e71 lea rcx, [rax + 0x48]
37c1e75 mov qword ptr [r15], rcx
37c1e78 lea rdx, [rax + 8]
37c1e90 mov rdi, r14
37c1e93 call 0x37c5ba0
37c1e98 test rax, rax
37c1e9b je 0x37c1ee5
37c1e9d cmp qword ptr [rdx + 0x10], 0
37c1ea2 je 0x37c1e40
37c1ea4 mov rsi, qword ptr [rax]
37c1ea7 mov ecx, dword ptr [rdx]
37c1ecc cmp ecx, 2
37c1ecf je 0x37c1e40
37c1ee5 mov ecx, 2
37c1eea mov dword ptr [rbx + 8], ecx
37c1eed mov rax, rbx
'''
def sha(b):return hashlib.sha256(b).hexdigest()
def check():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
 elf=ELFFile(io.BytesIO(data));secs=list(elf.iter_sections())
 def offset(a,n=1):
  s=next(s for s in secs if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  return s['sh_offset']+a-s['sh_addr']
 def read(a,n):return data[offset(a,n):offset(a,n)+n]
 _,fs,_=fde_extents(data);fs={f['start']:f for f in fs};assert fs[A]['end']==B and fs[A]['lsda'] is None
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 expected={int(l.split(' ',1)[0],16):l.split(' ',1)[1] for l in EXPECT.strip().splitlines()}
 def inspect(raw):
  ii=list(md.disasm(raw,A));assert sum(i.size for i in ii)==B-A;by={i.address:i for i in ii}
  for a,e in expected.items(): assert (by[a].mnemonic+' '+by[a].op_str)==e
  edges=[]
  for i in ii:
   if i.mnemonic.startswith('j'):
    assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by
    edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
  calls=[i for i in ii if i.mnemonic=='call'];assert len(calls)==1 and calls[0].op_str=='0x37c5ba0'
  return ii,edges
 raw=read(A,B-A);ii,edges=inspect(raw)
 for bad in [raw[:-1],raw+b'\x90']:
  try:inspect(bad)
  except AssertionError:pass
  else:raise AssertionError('accepted wrong extent')
 corrupt=[]
 for a in expected:
  i=next(i for i in ii if i.address==a);bad=bytearray(raw);bad[a-A+i.size-1]^=1
  try:inspect(bad)
  except (AssertionError,KeyError):corrupt.append(hex(a))
  else:raise AssertionError(('accepted semantic corruption',hex(a)))
 rel={r['r_offset']:r for s in secs if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 for a,t in [(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0)]:assert rel[a]['r_info_type']==8 and rel[a]['r_addend']==t
 snippets=[];contexts=[];caller_corrupt=[]
 sites={0x44789d0:{0x4478a23:'mov rbx, qword ptr [rip + 0x2067eee]',0x4478a7e:'call 0x3d9c150'},0x3d9c150:{0x3d9c1e9:'call 0x3ebda40'},0x3ebda40:{},0x3914880:{0x3914a11:'call 0x3db6290'},0x3db6290:{0x3db62b0:'call 0x37c1d50',0x3db6432:'call 0x37c1d50',0x3db62b9:'cmp ebp, 2',0x3db643c:'cmp r13d, 2',0x3db6419:'add rbx, 0x48'}}
 sites[0x3914880].update({0x3914a07:'lea rdi, [rsp + 0x20]',0x3914a0c:'lea rsi, [rsp + 0x50]'})
 sites[0x3db6290].update({0x3db62a1:'mov rbx, rsi',0x3db62a4:'mov r14, rdi',0x3db62a7:'lea rdx, [rsi + 0x48]',0x3db62ab:'lea rdi, [rsp + 0x28]',0x3db62b5:'mov ebp, dword ptr [rsp + 0x30]',0x3db62bc:'jne 0x3db62da',0x3db62be:'mov qword ptr [r14], 0',0x3db62c5:'mov qword ptr [r14 + 8], 8',0x3db62cd:'mov qword ptr [r14 + 0x10], 0',0x3db641d:'lea rdi, [rsp + 0x28]',0x3db6422:'lea rsi, [rsp + 0xf0]',0x3db642a:'lea rdx, [rsp + 0x138]',0x3db6437:'mov r13d, dword ptr [rsp + 0x30]',0x3db6440:'je 0x3db64ac'})
 for a,es in sites.items():
  f=fs[a];body=read(a,f['end']-a);cis=list(md.disasm(body,a));assert sum(i.size for i in cis)==len(body);by={i.address:i for i in cis}
  if a==0x3ebda40:
   leaf=[i for i in cis if i.mnemonic=='call' and i.op_str=='0x3914880'];assert len(leaf)==1;es[leaf[0].address]='call 0x3914880'
  for x,e in es.items():
   i=by[x];assert (i.mnemonic+' '+i.op_str)==e;snippets.append(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
   bad=bytearray(i.bytes);bad[-1]^=1
   decoded=list(md.disasm(bytes(bad),x))
   assert not (len(decoded)==1 and decoded[0].mnemonic+' '+decoded[0].op_str==e)
   caller_corrupt.append(hex(x))
  contexts.append(dict(start=hex(a),end=hex(f['end']),fde=hex(f['fde']),lsda=hex(f['lsda']) if f['lsda'] else None,sha256=sha(body)))
 # Revalidate the existing source-backed complete fallback, without new credit.
 reg=json.loads((ROOT/'research/byte-windows/dep-rust-core-01.json').read_text(encoding="utf-8"))
 rows=reg if isinstance(reg,list) else reg.get('windows',[])
 # Registry allocation may be a different dependency shard; resolve by id.
 fallback=None
 for path in sorted((ROOT/'research/byte-windows').glob('*.json')):
  d=json.loads(path.read_text(encoding="utf-8"));rs=d if isinstance(d,list) else d.get('windows',[])
  for r in rs:
   if r.get('start')==0x37c5ba0:fallback=r
 assert fallback is not None
 src=fallback['source'];blob=(ROOT/src['path']).read_bytes()[src['offset']:src['offset']+src['length']]
 assert src['length']==548 and sha(blob)==src['body_sha256'] and blob==read(0x37c5ba0,548)
 assert fs[0x37c5ba0]['end']==0x37c5dc4
 versions={'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),'capstone':capstone.__version__,'python':platform.python_version()}
 assert versions['rustc'].startswith('rustc 1.95.0 (59807616e ')
 flags=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind']
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='assets-filter-',dir=ROOT/'work') as tmp:
  tmp=Path(tmp);objects=[]
  for folder in ['first','second-path']:
   q=tmp/folder;q.mkdir();out=q/'filter.o'
   subprocess.run(flags+[str(P/'helper.rs'),'-o',str(out)],check=True);objects.append(out.read_bytes())
  assert objects[0]==objects[1]
  obj=ELFFile(io.BytesIO(objects[0]));source=obj.get_section_by_name('.text.filtered_next').data()
  sym=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='filtered_next');assert sym['st_size']==len(source)
  subprocess.run(['rustc','--edition=2024','--test','-C','opt-level=3',str(P/'tests.rs'),'-o',str(tmp/'tests')],check=True)
  output=subprocess.check_output([str(tmp/'tests'),'--test-threads=1'],text=True);assert '9 passed; 0 failed' in output
 comparison={'target_length':len(raw),'source_length':len(source),'target_sha256':sha(raw),'source_sha256':sha(source),'raw_equal':raw==source,'status':'equal' if raw==source else 'extent-mismatch' if len(raw)!=len(source) else 'byte-mismatch','masks':[],'aligned_credit':0}
 return dict(target=SHA,versions=versions,build_flags=flags,source_file_sha256=sha((P/'helper.rs').read_bytes()),object_sha256=sha(objects[0]),comparison=comparison,fde=fs[A],file_offset=hex(offset(A)),disassembly=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ii],cfg_edges=edges,semantic_corruption_rejections=corrupt,caller_context=contexts,caller_instructions=snippets,caller_corruption_rejections=caller_corrupt,boundary_rejections=2,constant_relocations=[{'slot':'0x64e0918','target':'0x64f06c0','type':8},{'slot':'0x64f06c0','target':'0x17785f0','type':8}],fallback=dict(id=fallback['id'],start=hex(0x37c5ba0),end=hex(0x37c5dc4),source=src,evidence=fallback['evidence'],raw_equal=True),tests=output.strip(),sequence_split_cases=6144)
def stable_result(result):
 # libtest wall time is a property of the host. Keep the full list of test
 # names, statuses, totals and all compiler and binary observations exact.
 tests,count=re.subn(r'(?<=; finished in )[0-9]+[.][0-9]{2}s\Z','<elapsed>',result['tests'])
 if count!=1: raise AssertionError('missing or invalid terminal libtest duration')
 return dict(result,tests=tests)

def compare(result):
 archive=(P/'observations.json').read_bytes()
 if sha(archive)!='07c4f4639217c14eaba47d66d5a6186762362443339218ec9655f432656e3fd8':
  raise AssertionError('historical observations changed')
 if stable_result(result)!=stable_result(json.loads(archive)):
  raise AssertionError('fresh result differs from recorded evidence')

if __name__=='__main__':
 if not __debug__: raise SystemExit('run with Python assertions enabled')
 assert not sys.argv[1:];result=check()
 (ROOT/'work/assets-filter-next-fresh.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 compare(result)
 print(f'PASS: target digest/FDE/CFG; {len(result["semantic_corruption_rejections"])} operand corruption rejections; direct caller chain; existing 548-byte fallback source equality; two fresh identical Rust objects; 9 tests, including 6144 sequence/split cases.')
 print('UNMATCHED candidate:',json.dumps(result['comparison'],sort_keys=True))
 print('No target execution, normalization masks, new registered bytes or gate credit.')
