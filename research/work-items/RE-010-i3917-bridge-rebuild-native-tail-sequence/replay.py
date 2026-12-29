#!/usr/bin/env python3
"""Static ELF checks and newly authored Rust only. No captured execution."""
import hashlib, io, json, random, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.dwarf.callframe import FDE
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/w32-native-tail-sequence'
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x169e1d0
LENGTH=370
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):
 return subprocess.run([str(a) for a in args],check=True,capture_output=True,text=True,**kw).stdout

def va(e,a,n):
 for s in e.iter_segments():
  if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
   return s.data()[a-s['p_vaddr']:a-s['p_vaddr']+n]
 raise AssertionError('unmapped address')
def inspect():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert sha(blob)==DIGEST
 e=ELFFile(io.BytesIO(blob)); fdes={f['initial_location']:f for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 assert fdes[START]['address_range']==LENGTH
 b=va(e,START,LENGTH)
 assert sha(b)=='635aec4280187d5946c35732d6b09ca9cd1dfe10da55648f599cbf4025d0fb22'
 cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True
 ins=list(cs.disasm(b,START));assert sum(i.size for i in ins)==LENGTH
 rels={r['r_offset']:dict(r.entry) for s in e.iter_sections() if isinstance(s,RelocationSection) for r in s.iter_relocations()}
 edges=[]; refs=[]; callees=set()
 for i in ins:
  if i.mnemonic.startswith('j') or i.mnemonic=='call':
   edges.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
  if i.mnemonic=='call' and i.operands[0].type==2:callees.add(i.operands[0].imm)
  for op in i.operands:
   if op.type==3 and i.reg_name(op.mem.base)=='rip':
    a=i.address+i.size+op.mem.disp;r=rels.get(a)
    refs.append({'site':hex(i.address),'destination':hex(a),'relocation':r})
    if r and r.get('r_addend') in fdes:callees.add(r['r_addend'])
 table=va(e,0x47b770,20); destinations=[0x47b770+x for x in struct.unpack('<5i',table)]
 assert destinations==[0x169e290,0x169e290,0x169e2ab,0x169e31c,0x169e2ba]
 anchors=[]
 for a,n in [(0x169e350,0x24b)]:
  assert fdes[a]['address_range']==n
  for i in cs.disasm(va(e,a,n),a):
   if i.mnemonic=='call' and i.operands[0].type==2 and i.operands[0].imm==START:
    anchors.append([hex(i.address),i.bytes.hex(),i.op_str])
 assert anchors
 helper=[]
 for a in sorted(callees):
  f=fdes[a];n=f['address_range'];helper.append({'start':hex(a),'length':n,'sha256':sha(va(e,a,n))})
 rec={'artifact_sha256':DIGEST,'start':hex(START),'file_offset':hex(START-0x1000),'length':LENGTH,'body_sha256':sha(b),'fde_offset':fdes[START].offset,'cie_offset':fdes[START].cie.offset,'cfg_edges':edges,'rip_references':refs,'helpers':helper,'table':{'address':'0x47b770','hex':table.hex(),'destinations':list(map(hex,destinations))},'caller_xrefs':anchors}
 asm='\n'.join(f'{i.address:x} {i.bytes.hex():32} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
 return rec,asm,b

def object_record(path,target):
 e=ELFFile(io.BytesIO(path.read_bytes()))
 sec=next(s for s in e.iter_sections() if s.name.startswith('.text.') and 'append_sequence' in s.name)
 table=next(s for s in e.iter_sections() if s.name.startswith('.rodata.') and 'append_sequence' in s.name)
 bindings={sec.name:START,table.name:0x47b770}
 bodies={sec.name:sec.data(),table.name:table.data()}
 placed={n:bytearray(b) for n,b in bodies.items()};rows=[]
 for rsec in e.iter_sections():
  if not isinstance(rsec,RelocationSection):continue
  destsec=e.get_section(rsec['sh_info'])
  if destsec.name not in bodies:continue
  syms=e.get_section(rsec['sh_link'])
  for r in rsec.iter_relocations():
   sym=syms.get_symbol(r['r_info_sym']);name=sym.name or e.get_section(sym['st_shndx']).name;off=r['r_offset'];kind=r['r_info_type'];add=r['r_addend']
   assert kind in (2,4,9)
   if name in bindings:dest=bindings[name]+sym['st_value']
   elif 'head_size' in name:dest=0x169e650
   elif 'tail_size' in name:dest=0x169e6d0
   elif 'write_head' in name:dest=0x169e5a0
   elif 'write_raw' in name:dest=0x169df80
   elif name=='external_grow':dest=0x64e2160
   elif 'panic_const_add_overflow' in name:dest=0x64df520
   elif name.startswith('.data.rel.ro.'):
    assert off in (0x9a,0xa7);dest={0x9a:0x6408e48,0xa7:0x6408e30}[off]
   else:raise AssertionError(name)
   struct.pack_into('<i',placed[destsec.name],off,dest+add-(bindings[destsec.name]+off))
   rows.append(dict(section=destsec.name,offset=off,type=kind,addend=add,symbol=name,symbol_value=sym['st_value'],destination=hex(dest)))
 expected={sec.name:target,table.name:bytes.fromhex(json.loads((P/'target.json').read_text(encoding="utf-8"))['table']['hex'])}
 assert len(sec.data())==370 and len(table.data())==20
 assert all(bytes(placed[n])==expected[n] for n in bodies)
 def place(inputs,relocations):
  assert set(inputs)==set(bodies)
  out={n:bytearray(v) for n,v in inputs.items()}
  for n in inputs:assert len(inputs[n])==len(expected[n])
  for r in relocations:
   n=r['section'];off=r['offset'];assert 0<=off<=len(out[n])-4
   struct.pack_into('<i',out[n],off,int(r['destination'],16)+r['addend']-(bindings[n]+off))
  return out
 assert place(bodies,rows)==placed
 controls=0
 for name,body in bodies.items():
  rr=[r for r in rows if r['section']==name]
  for k in range(len(body)):
   if any(r['offset']<=k<r['offset']+4 for r in rr):continue
   bad=dict(bodies);mut=bytearray(body);mut[k]^=1;bad[name]=mut
   assert place(bad,rows)[name]!=expected[name];controls+=1
  for index,r in enumerate(rows):
   if r['section']!=name:continue
   for delta in (-1,1):
    changed=[dict(x) for x in rows];changed[index]['addend']+=delta
    assert place(bodies,changed)[name]!=expected[name];controls+=1
  bad=dict(bodies);bad[name]=body[:-1]
  try:place(bad,rows)
  except AssertionError:controls+=1
  else:raise AssertionError('truncated source accepted')
 return {'object_sha256':sha(path.read_bytes()),'source_length':370,'target_length':370,'comparison':'conditional-relocation-placement','raw_equal':sec.data()==target,'raw_equal_bytes':sum(a==b for a,b in zip(sec.data(),target)), 'relocations':rows,'comparison_controls':controls,'sections':[{ 'name':n,'source_hex':b.hex(),'placed_hex':placed[n].hex(),'source_sha256':sha(b),'target_sha256':sha(expected[n]),'length':len(b)} for n,b in bodies.items()], 'masks':[]}

LIMIT=2**32-1
def checked(x):
 if x>LIMIT:raise OverflowError
 return x
def h(n):
 tag,x,*_=n
 return checked(x*32) if tag==0 else checked(sum(h(c) for c in x)) if tag==1 else 32
def t(n):
 tag,x,*_=n
 return 0 if tag in (0,1) else checked(x*32) if tag==2 else checked((32 if tag==4 else 0)+sum(h(c)+t(c) for c in x))
def identity(n):return n[2] if n[0] in (0,2) else 100+n[0]
def oracle(nodes):
 events=[];out=[bytes([0xa5])*32]
 def seq(ns):
  sizes=[]
  for n in ns:
   events.append(f'h{identity(n)}');sizes.append(h(n));checked(sum(sizes))
  tails=[]
  for n in ns:
   offset=checked(sum(sizes)+sum(tails));i=identity(n)
   events.append(f'w{i}:{offset}');out.append(bytes([i])+bytes(27)+offset.to_bytes(4,'big'))
   events.append(f't{i}');tails.append(t(n));checked(sum(sizes)+sum(tails))
  for n in ns:
   tag,x,*_=n
   if tag==2:events.append(f'r{identity(n)}');out.append(bytes([identity(n)])*32)
   elif tag in (3,4):
    if tag==4:out.append(bytes(28)+(len(x)&LIMIT).to_bytes(4,'big'))
    seq(x)
 try:seq(nodes);status='ok'
 except OverflowError:status='panic'
 return status+'|'+','.join(events)+'|'+b''.join(out).hex()
def encode(n):
 tag,x,*_=n
 return f'{tag} {x} {n[2]}' if tag in (0,2) else f'{tag} {len(x)} '+' '.join(map(encode,x))
def fixtures():
 rng=random.Random(391732)
 def node(depth):
  tag=rng.randrange(5) if depth else rng.choice([0,2])
  return (tag,rng.randrange(4),rng.randrange(1,100)) if tag in (0,2) else (tag,[node(depth-1) for _ in range(rng.randrange(4))])
 rows=[[],[(0,0,1)],[(2,0,2)],[(1,[])],[(3,[])],[(4,[])],[(4,[(2,1,7),(4,[(2,2,8)])])]]
 for tag in [0,2]:
  for count in [0,1,2,0x7fffffe,0x7ffffff,0x8000000,0xffffffff]:
   rows.extend([[(tag,count,9)],[(tag,count,9),(2,1,10)],[(2,1,10),(tag,count,9)]])
 # Final offset overflow and initial head overflow; no giant allocation.
 rows.extend([[(2,0x7ffffff,11)],[(0,0x7ffffff,12),(0,1,13)],[(2,1,14),(2,0x7fffffe,15)],[(3,[(0,0x7ffffff,16),(0,1,17)])]])
 rows.extend([[node(3) for _ in range(rng.randrange(5))] for _ in range(700)])
 return [(cap,ns) for ns in rows for cap in (0,1,64)]
def compile_rs(source,out,library=False):
 args=['rustc','+1.95.0','--edition=2021','--crate-name','bridge_tail_dispatch','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1','--remap-path-prefix',str(P)+'=/packet','--remap-path-prefix',str(W)+'=/work']
 if library:args+=['--crate-type=rlib','--emit=obj,link','--out-dir',out]
 else:args+=['--extern','bridge_tail_dispatch='+str(out.parent/'libbridge_tail_dispatch.rlib'),'-o',out]
 run(args+[source])
def main():
 W.mkdir(parents=True,exist_ok=True);record='--record' in sys.argv
 if not record:
  for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
   digest,name=line.split('  ',1);assert sha((ROOT/name).read_bytes())==digest, name
 focused=json.loads((P/'focused-inputs.json').read_text(encoding="utf-8"))
 assert focused['window_record']['start']==START and focused['window_record']['end']==START+LENGTH
 assert focused['seed_record']['binary_sha256']==DIGEST
 assert focused['bridge_component']['id']=='bridge'
 rec,asm,target=inspect()
 assert focused['window_record']['target_body_sha256']==rec['body_sha256']
 if record:(P/'target.json').write_text(json.dumps(rec,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text(asm, encoding="utf-8")
 else:assert rec==json.loads((P/'target.json').read_text(encoding="utf-8"));assert asm==(P/'observations.asm').read_text(encoding="utf-8")
 # Full-byte integrity controls, separately from behavioral mutants.
 for k in range(len(target)):
  bad=bytearray(target);bad[k]^=1;assert sha(bad)!=rec['body_sha256']
 assert sha(target[:-1])!=rec['body_sha256']
 for k in range(20):
  b=bytearray.fromhex(rec['table']['hex']);b[k]^=1
  assert [0x47b770+x for x in struct.unpack('<5i',b)]!=[int(x,16) for x in rec['table']['destinations']]
 for suffix in ['a','b']:
  (W/suffix).mkdir(exist_ok=True);compile_rs(P/'dispatch.rs',W/suffix,True)
 assert (W/'a/bridge_tail_dispatch.o').read_bytes()==(W/'b/bridge_tail_dispatch.o').read_bytes()
 obj=object_record(W/'a/bridge_tail_dispatch.o',target)
 if record:(P/'comparison.json').write_text(json.dumps(obj,indent=2)+'\n', encoding="utf-8")
 else:assert obj==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
 compile_rs(P/'driver.rs',W/'a/driver')
 cases=fixtures();stdin='\n'.join(f'{cap} {len(ns)} '+' '.join(map(encode,ns)) for cap,ns in cases)+'\n';expected=[oracle(ns) for _,ns in cases]
 observed=run([W/'a/driver'],input=stdin).splitlines();assert observed==expected, next(((i,a,b) for i,(a,b) in enumerate(zip(observed,expected)) if a!=b),('length',len(observed),len(expected)))
 mutations={
 'little-endian-count':('children.len() as u32).to_be_bytes()','children.len() as u32).to_le_bytes()'),
 'missing-array-word':('*v.add(2) = len.wrapping_add(1);','*v.add(2) = len;'),
 'wrapping-tail-offset':('offset + unsafe { tail_size(node) }','offset.wrapping_add(unsafe { tail_size(node) })'),
 'static-tail-recursion':('Node::Static(..) | Node::StaticGroup(..) => {},','Node::Static(..) => {}, Node::StaticGroup(children) => append_sequence(out, children),'),
 'skip-raw-tail':('unsafe { write_raw(out, token); }','{ let _ = token; }'),
 }
 rejects={}
 for name,(old,new) in mutations.items():
  d=W/name;d.mkdir(exist_ok=True);s=(P/'dispatch.rs').read_text(encoding="utf-8");assert old in s
  (d/'dispatch.rs').write_text(s.replace(old,new), encoding="utf-8");(d/'driver.rs').write_text((P/'driver.rs').read_text(encoding="utf-8"), encoding="utf-8");compile_rs(d/'dispatch.rs',d,True);compile_rs(d/'driver.rs',d/'driver')
  got=run([d/'driver'],input=stdin).splitlines();rejects[name]=sum(a!=b for a,b in zip(got,expected));assert len(got)==len(expected) and rejects[name]>0
 print(json.dumps({'fixtures':len(cases),'overflow_cases':sum(x.startswith('panic') for x in expected),'mutant_rejections':rejects,'integrity_controls':391,'comparison_controls':obj['comparison_controls'],'two_builds_identical':True,'source_length':obj['source_length'],'target_length':LENGTH,'comparison':obj['comparison'],'raw_equal':obj['raw_equal'],'relocations':len(obj['relocations']),'target_sha256':DIGEST},sort_keys=True))
if __name__=='__main__':main()
