#!/usr/bin/env python3
"""No-argument offline comparison; executes only independently authored Rust."""
import bisect, hashlib, json, resource, shutil, struct, subprocess, sys
resource.setrlimit(resource.RLIMIT_CORE, (0,0))
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
WORK=ROOT/'work/w34-json-outcome'
WORK.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/'tools'))
import evm_call_outcome_codec_115 as m
import fde_extents
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
from elftools.elf.elffile import ELFFile
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A,B=0x5af5b00,0x5af5ed6
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.run(args,check=True,capture_output=True,text=True,**kw)
inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
for name,digest in inputs['sources'].items():assert sha((ROOT/name).read_bytes())==digest,name
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
def authenticate(data):
 assert sha(data)==SHA, 'target digest mismatch'
authenticate(raw)
im=m.Image(raw)
_,fdes,_=fde_extents.fde_extents(raw)
fde=next(f for f in fdes if f['start']==A)
assert fde['end']==B
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
ins=list(md.disasm(im.read(A,B-A),A));assert sum(i.size for i in ins)==B-A
addresses={i.address for i in ins}
for i in ins:
 if i.mnemonic.startswith('j') and i.operands[0].type==2:assert i.operands[0].imm in addresses
# Independent decoder agrees with Capstone on every instruction boundary.
for i in ins:assert m.decode(im,i.address).length==i.size
# Focused direct-call census, verified by decoding each containing FDE.
section=im.section_of(A); code=im.read(section['address'],section['size']); cursor=0; xrefs=[]
starts=[f['start'] for f in fdes]
while True:
 cursor=code.find(b'\xe8',cursor)
 if cursor<0:break
 va=section['address']+cursor
 if cursor+5<=len(code) and va+5+struct.unpack_from('<i',code,cursor+1)[0]==A:
  f=fdes[bisect.bisect_right(starts,va)-1]
  if va<f['end']:
   decoded=list(md.disasm(im.read(f['start'],f['end']-f['start']),f['start']))
   if any(i.address==va and i.mnemonic=='call' for i in decoded):xrefs.append({'va':hex(va),'fde_start':hex(f['start']),'fde_end':hex(f['end']),'bytes':im.read(va,5).hex()})
 cursor+=1
text=''.join(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins)
assert text==(HERE/'observations.txt').read_text(encoding="utf-8")
table=0x93d270
arms=[table+struct.unpack('<i',im.read(table+4*i,4))[0] for i in range(4)]
assert all(a in addresses for a in arms)
V,S,I,D=0x30000000,0x31000000,0x10000000,0x40000000
covered=set()
class Panic(Exception):pass
def oracle(row,image=im):
 tag,prefix,spare,fail,state,variant,gas=row
 grows=[];calls=[]
 def grow(q,args):
  b,length,n,align,size=args
  assert (b,length,align,size)==(V,q.load(V+16,8),1,1)
  cap=q.load(V,8);assert cap-length<n
  grows.append(f'{length}:{n}');q.store(V,max(cap*2,length+n,8),8);return 0
 def append(q,s):
  length=q.load(V+16,8);cap=q.load(V,8)
  if cap-length<len(s):grow(q,(V,length,len(s),1,1))
  for k,b in enumerate(s):q.store(D+length+k,b,1)
  q.store(V+16,length+len(s),8)
 def string(q,args):
  b,p,n,_,_=args;assert b==V
  s=image.read(p,n);calls.append('s:'+s.decode());append(q,s);return 0
 def field(kind):
  def f(q,args):
   c,p,n,v,_=args
   key=image.read(p,n).decode();assert key==('gas_used' if kind==1 else 'bytes')
   assert v==I+(8 if kind==1 else 16)
   assert q.load(c+8,8)==S
   calls.append(f'{key}:{q.load(v,8)}:{q.load(c,1)}:{q.load(c+1,1)}')
   q.store(c,(state&3) if kind==1 else ((state>>2)&3),1);q.store(c+1,variant,1)
   append(q,b'G' if kind==1 else b'B')
   return 0xe770000000000000+kind if fail==kind else 0
  return f
 def panic(q,args):raise Panic()
 q=m.Machine(image,{0x5963a10:grow,0x50a3510:string,0x5077210:field(1),0x507a4c0:field(2),('slot',0x64df730):panic})
 q.store(V,prefix+spare,8);q.store(V+8,D,8);q.store(V+16,prefix,8);q.store(S,V,8)
 q.store(I,tag,8);q.store(I+8,gas,8);q.store(I+16,0x123456789abcdef,8)
 for k in range(prefix):q.store(D+k,0x50,1)
 q.regs[7]=I;q.regs[6]=S
 try:q.run(A,limit=500)
 except Panic:
  covered.update(q.trace);return 'panic'
 covered.update(q.trace)
 output=bytes(q.load(D+k,1) for k in range(q.load(V+16,8))).hex()
 return '\t'.join([output,str(q.load(V,8)),str(q.regs[0]),','.join(grows),','.join(calls)])
rows=[]
for tag in range(4):
 for prefix in [0,3]:
  for spare in range(22):
   for fail in ([0,1,2] if tag==0 else [0]):
    for state in ([0,2,8,10] if tag==0 else [0]):
     for variant in ([0,1] if tag==0 else [1]):
      for gas in ([0,2**64-1] if tag==0 else [0]):rows.append((tag,prefix,spare,fail,state,variant,gas))
rows.extend([(0,0,0,1,1,1,0),(0,3,0,2,4,1,2**64-1)])
expected=[oracle(r) for r in rows]
stdin=''.join(' '.join(map(str,r))+'\n' for r in rows)
def build(label,replacement=None,opt='3'):
 out=WORK/label;out.mkdir(exist_ok=True)
 source=(HERE/'candidate.rs').read_text(encoding="utf-8")
 if replacement:
  old,new=replacement;assert source.count(old)>=1;source=source.replace(old,new)
 (out/'candidate.rs').write_text(source, encoding="utf-8");shutil.copyfile(HERE/'probe.rs',out/'probe.rs')
 flags=['--edition=2021','-C',f'opt-level={opt}','--remap-path-prefix',f'{out}=/recovered']
 run(['rustc',*flags,'probe.rs','-o','probe'],cwd=out)
 got=run([str(out/'probe')],input=stdin).stdout.splitlines()
 assert len(got)==len(expected)
 bad=sum(a!=b for a,b in zip(got,expected))
 if replacement:assert bad,label
 else:assert bad==0,[(rows[i],expected[i],got[i]) for i in range(len(got)) if expected[i]!=got[i]][:2]
 return {'mismatches':bad,'output_sha256':sha(('\n'.join(got)+'\n').encode())}
results={x:build(x,opt=o) for x,o in [('optimized','3'),('debug','0')]}
mutants={
 'reserve-equality':('(*b).capacity == (*b).length','(*b).capacity <= (*b).length + 1'),
 'swapped-unit':('1 => b"OutOfGas", 2 => b"Error"','1 => b"Error", 2 => b"OutOfGas"'),
 'error-loss':('if error != 0 { return error; }','if error != 0 { return 0; }'),
 'omit-inner-close':("if compound.variant != 0 { byte(b, b'}'); }",''),
}
# The over-reserve mutant fails the helper contract rather than producing rows.
for label,mutation in mutants.items():
 try:results[label]=build(label,mutation)
 except subprocess.CalledProcessError as error:
  assert label=='reserve-equality' and error.returncode==-6
  assert 'assertion failed' in error.stderr
  results[label]={'rejected_exit':error.returncode}
# Both impossible successful-field states route to the target's invariant panic.
panic_rows=[(0,0,0,0,1,1,0),(0,0,20,0,4,1,0)]
for r in panic_rows:
 assert oracle(r)=='panic'
 p=subprocess.run([str(WORK/'optimized/probe')],input=' '.join(map(str,r))+'\n',text=True,capture_output=True)
 assert p.returncode==77
# A target code mutation must change comparison, independently of authentication.
mut=bytearray(raw);sec=im.section_of(0x5af5b38)
# Image section entries expose file offsets, not rebased provider addresses.
offset=sec['offset']+0x5af5b38-sec['address']+3
assert mut[offset]==0x7b
mut[offset]=0x5b
changed=m.Image(bytes(mut))
try: authenticate(mut)
except AssertionError: pass
else: raise AssertionError('corruption accepted by digest guard')
changed_count=sum(oracle(r,changed)!=e for r,e in zip(rows,expected))
assert changed_count>0
# Compile a standalone native object, retaining honest unequal extents.
obj=WORK/'candidate.o'
run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','--remap-path-prefix',f'{HERE}=/recovered',str(HERE/'candidate.rs'),'-o',str(obj)],cwd=HERE)
with obj.open('rb') as f:
 elf=ELFFile(f);sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='json_outcome')
 section=elf.get_section(sym['st_shndx']);body=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rels=[]
 for rs in elf.iter_sections():
  if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
   syms=elf.get_section(rs['sh_link'])
   for r in rs.iter_relocations():rels.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name,'symbol_section':str(syms.get_symbol(r['r_info_sym'])['st_shndx'])})
report={'target_sha256':SHA,'direct_xrefs':xrefs,'fde':fde,'body_sha256':sha(im.read(A,B-A)),'instructions':len(ins),'reached_including_panic':len(covered),'unreached':[hex(a) for a in sorted(addresses-covered)],'cases':len(rows),'results':results,'panic_cases':len(panic_rows),'target_mutation_mismatches':changed_count,'table':{'va':hex(table),'bytes':im.read(table,16).hex(),'arms':[hex(a) for a in arms]},'native_candidate':{'size':len(body),'sha256':sha(body),'target_size':B-A,'raw_equal':body==im.read(A,B-A),'relocations':rels},'calls':[{'va':hex(i.address),'instruction':i.mnemonic+' '+i.op_str} for i in ins if i.mnemonic=='call'],'compiler':run(['rustc','--version']).stdout.strip()}
second=WORK/'candidate-second.o'
run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','--remap-path-prefix',f'{HERE}=/recovered',str(HERE/'candidate.rs'),'-o',str(second)],cwd=HERE)
assert obj.read_bytes()==second.read_bytes()
report['two_objects_equal']=True
(WORK/'candidate-body.bin').write_bytes(body)
if (HERE/'candidate-body.hex').exists(): assert body.hex()+'\n'==(HERE/'candidate-body.hex').read_text(encoding="utf-8")
(WORK/'rows.tsv').write_text('\n'.join(expected)+'\n', encoding="utf-8")
print(json.dumps(report,indent=2))
