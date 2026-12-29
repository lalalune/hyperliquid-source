#!/usr/bin/env python3
"""MIT. Static #115 evidence replay; runs only independently authored Rust tests."""
import hashlib,io,json,re,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
from x4_drain_reachability_static import parse_lsda
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x3cc5ab0; B=0x3cc5bc3
FLAGS=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=unwind']
def sha(x):return hashlib.sha256(x).hexdigest()
def run(a):return subprocess.run(a,cwd=ROOT,check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes(); assert sha(data)==SHA
 elf=ELFFile(io.BytesIO(data)); secs=list(elf.iter_sections())
 def off(a,n=1):
  s=next(s for s in secs if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']);return s['sh_offset']+a-s['sh_addr']
 def raw(a,b):return data[off(a,b-a):off(a,b-a)+b-a]
 _,fs,_=fde_extents(data); fs={f['start']:f for f in fs}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 bodies=[];ins={}
 for a,b in [(A,B),(0x44789d0,0x447946b),(0x3895120,0x3895294),(0x4566240,0x45663b8)]:
  f=fs[a];assert f['end']==b
  ii=list(md.disasm(raw(a,b),a));assert sum(i.size for i in ii)==b-a
  ins.update({i.address:i for i in ii}); bodies.append(dict(start=hex(a),end=hex(b),offset=hex(off(a)),fde=hex(f['fde']),lsda=hex(f['lsda']) if f['lsda'] else None,sha256=sha(raw(a,b))))
 target=raw(A,B); ii=[i for a,i in sorted(ins.items()) if A<=a<B]
 cfg=[]
 for i in ii:
  if i.mnemonic.startswith('j'):
   assert i.operands[0].imm in ins and A<=i.operands[0].imm<B;cfg.append([hex(i.address),hex(i.operands[0].imm)])
 rel={r['r_offset']:r for s in secs if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 refs=[]
 for slot,t in [(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0)]:
  r=rel[slot];assert r['r_info_type']==8 and r['r_addend']==t;refs.append([hex(slot),hex(t)])
 r=rel[0x64e8ff0];assert r['r_info_type']==8;refs.append(['0x64e8ff0',hex(r['r_addend'])])
 selected=[0x4478a23,0x4478aa4,0x4478aa9,0x4478ab1,0x4478ab9,0x4478ac1,0x4478ac9,0x4478acc,0x4478acf,0x4478ad5,0x4478ad7,0x4478ada,0x4478f57,0x4478f5c,0x4478f61,0x4478f66,0x4478f6b,0x4478f70,0x4478fa5,0x4478fa9]
 def row(i):return [hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
 # Independent expectations for the newly resolved control/data decisions.
 for a,s in {0x3cc5aec:'cmp rdx, 0x40',0x3cc5af0:'jbe 0x3cc5b34',0x3cc5b1a:'call 0x3895120',0x3cc5b1f:'movabs rax, 0x8000000000000000',0x3cc5b29:'mov qword ptr [rbx], rax',0x3cc5b51:'xor esi, esi',0x3cc5b53:'call 0x4566240',0x4478acc:'neg rax',0x4478acf:'jno 0x4478f57'}.items():
  i=ins[a];assert i.mnemonic+' '+i.op_str==s
 lsda=parse_lsda(data,fs[A]['lsda'],A)
 def landing(call):
  return next(e['landing_pad'] for e in lsda['entries'] if int(e['start'],16)<=call<int(e['end'],16))
 assert not any(int(e['start'],16)<=0x3cc5b81<int(e['end'],16) for e in lsda['entries'])
 for a in [0x3cc5adc,0x3cc5b90]:assert landing(a)=='0x3cc5bb0'
 assert landing(0x3cc5b53)=='0x3cc5b9b';assert landing(0x3cc5b1a) is None
 reused=[]
 for filename,ident in [('dep-rust-alloc-01.json','node115-coll-w12-3895120'),('dep-rust-alloc-02.json','node115-w20-unattributed-b-4566240')]:
  j=json.loads((ROOT/'research/byte-windows'/filename).read_text(encoding="utf-8")); rows=j if isinstance(j,list) else j['windows']
  r=next(r for r in rows if r['id']==ident);s=r['source'];blob=(ROOT/s['path']).read_bytes()[s['offset']:s['offset']+s['length']]
  assert sha(blob)==s['body_sha256'] and blob==raw(r['start'],r['end']);reused.append(dict(id=ident,sha256=sha(blob),bytes=len(blob)))
 with tempfile.TemporaryDirectory(prefix='representation-',dir=ROOT/'work') as tmp:
  tmp=Path(tmp);objects=[]
  for n in (1,2):
   p=tmp/f'{n}.o';run(['rustc',*FLAGS,str(P/'helper.rs'),'-o',str(p)]);objects.append(p.read_bytes())
  assert objects[0]==objects[1]
  obj=ELFFile(io.BytesIO(objects[0]));source=obj.get_section_by_name('.text.choose_representation').data()
  sym=obj.get_section_by_name('.symtab');rs=obj.get_section_by_name('.rela.text.choose_representation')
  relocations=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=sym.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
  test=tmp/'tests';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(P/'tests.rs'),'-o',str(test)])
  tests=run([str(test),'--test-threads=1'])
  tests=re.sub(r'finished in [0-9.]+s', 'finished in <elapsed>s', tests)
  # Plausible threshold error must be detected by the tests.
  (tmp/'helper.rs').write_text((P/'helper.rs').read_text(encoding="utf-8").replace('h.length > 64','h.length >= 64'), encoding="utf-8")
  (tmp/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8");wrong=tmp/'wrong'
  run(['rustc','--edition=2021','--test',str(tmp/'tests.rs'),'-o',str(wrong)])
  result=subprocess.run([str(wrong),'--test-threads=1'],cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);assert result.returncode!=0 and 'FAILED' in result.stdout
 # Each byte is covered by a complete decoded-instruction snapshot, without masks.
 controls=0
 expected=[row(i) for i in ii]
 for o in range(len(target)):
  bad=bytearray(target);bad[o]^=1
  assert [row(i) for i in md.disasm(bad,A)]!=expected;controls+=1
 for bad in [target[:-1],target+b'\x90']:assert [row(i) for i in md.disasm(bad,A)]!=expected
 result=dict(target=SHA,analysis_tools={name:sha((ROOT/'tools'/name).read_bytes()) for name in ['fde_extents.py','x4_drain_reachability_static.py']},functions=bodies,instructions=expected,caller=[row(ins[a]) for a in selected],cfg=cfg,relocations=refs,lsda=lsda,reused_helpers=reused,
  compiler=run(['rustc','--version']).strip(),flags=FLAGS,source_sha256=sha((P/'helper.rs').read_bytes()),object_sha256=sha(objects[0]),candidate_body_sha256=sha(source),candidate_bytes=len(source),target_bytes=len(target),comparison='extent-mismatch' if len(source)!=len(target) else 'unmatched',candidate_relocations=relocations,candidate_disassembly=[row(i) for i in md.disasm(source,0)],controls=dict(byte_mutations=controls,extent=2,wrong_threshold=1),tests=tests)
 if '--record' in sys.argv:(P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
 else:assert result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'observation drift'
 print(json.dumps({k:result[k] for k in ['compiler','candidate_bytes','target_bytes','comparison','controls','tests']},indent=2))
if __name__=='__main__':main()
