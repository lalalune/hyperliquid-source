#!/usr/bin/env python3
"""MIT. Offline ELF/data-link comparison and static callback evaluation."""
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b):return hashlib.sha256(b).hexdigest()
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==SHA
secs=sections(raw); fdes={f['start']:f for f in fde_extents(raw)[1]}
def offset(a,n=1):
 s=next(s for s in secs if s['name']!='.bss' and s['address']<=a and a+n<=s['address']+s['size']);return s['offset']+a-s['address']
def read(a,n):
 o=offset(a,n);b=raw[o:o+n];assert len(b)==n;return b
def u64(a):return struct.unpack('<Q',read(a,8))[0]
s=next(s for s in secs if s['name']=='.rela.dyn');rel={}
for o in range(s['offset'],s['offset']+s['size'],24):
 a,t,v=struct.unpack_from('<QQq',raw,o)
 if t==8:rel[a]=(v,o)
def rr(a):
 v,o=rel[a];return dict(slot=hex(a),target=hex(v),file_offset=hex(o),bytes=raw[o:o+24].hex())
def cstr(a):return read(a,128).split(b'\0')[0].decode()
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
callbacks=[('bins_callback',0x636c880,0x64ddc20,35),('lextents_callback',0x636c8c0,0x64ddb80,195)]
objects={'bins_descriptor':(0x64ddc10,16),'lextents_descriptor':(0x64ddb70,16),'bins_root':(0x64ddc20,40),'lextents_root':(0x64ddb80,40),'bins_leaves':(0x64ddc60,80),'lextents_leaves':(0x64ddbc0,80)}
external={'gate_a':0x6713606,'gate_b':0x6717690,'empty':0x4376fd,'live':0x44a6ff,'accum':0x43e9bc,'h_6377530':0x6377530,'h_6377020':0x6377020,'h_63772b0':0x63772b0,'h_6376da0':0x6376da0}
placements={k:v[0] for k,v in objects.items()}|external|{n:a for n,a,_,_ in callbacks}
assert {k:cstr(external[k]) for k in ['empty','live','accum']}=={'empty':'','live':'live','accum':'accum'}
for n,a in external.items():
 if n.startswith('h_'):assert a in fdes
for a in (external['gate_a'],external['gate_b']):
 assert any(s['name']=='.bss' and s['address']<=a<s['address']+s['size'] for s in secs)
code=[]
def record(a,b,role):
 data=read(a,b-a);ins=list(md.disasm(data,a));assert sum(i.size for i in ins)==len(data)
 owner=next(f for f in fdes.values() if f['start']<=a and b<=f['end'])
 code.append(dict(role=role,start=hex(a),end=hex(b),file_offset=hex(offset(a)),fde=owner,sha256=sha(data),instructions=[dict(va=hex(i.address),bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in ins]))
 return ins
programs=[]
for n,a,root,bound in callbacks:
 ins=record(a,fdes[a]['end'],n);assert fdes[a]['end']==a+51
 assert [i.mnemonic for i in ins]==['endbr64','lea','cmp','je','lea','cmp','jne','cmp','ja','lea','ret','nop','xor','ret']
 refs=[i.address+i.size+o.mem.disp for i in ins for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
 assert refs==[external['gate_a'],external['gate_b'],root]
 assert ins[7].operands[1].imm==bound
 assert read(a+51,13)==b'\xcc'*13
 assert all(i.operands[0].imm==a+48 for i in ins if i.mnemonic in ('je','jne','ja'))
 programs.append(ins)
record(0x636e668,0x636e68f,'name resolver callback ABI slice')
record(0x63a8b59,0x63a8b7d,'MIB walker callback ABI slice')
# Parent path establishes ownership and the edge into each descriptor.
paths=[]
for label,descriptor in [('bins',0x64ddc10),('lextents',0x64ddb70)]:
 node=0x64da4c0;chain=[]
 for key in ['prof','stats',label]:
  p=rel[node+24][0];chain.append(rr(node+24))
  rows=[p+40*i for i in range(u64(node+16)) if cstr(rel[p+40*i+8][0])==key]
  assert len(rows)==1;node=rows[0]
 assert u64(node+16)==1 and rel[node+24][0]==descriptor
 chain.extend([rr(node+24),rr(descriptor+8)])
 paths.append(dict(path='prof.stats.'+label,parent=hex(node),relocations=chain))
# Evaluate actual decoded instructions; unknown operations/reads fail closed.
def evaluate(ins,ga,gb,index,visits=None,edges=None,missing=None):
 table={i.address:i for i in ins};pc=ins[0].address;regs={'rcx':index};mem={external['gate_a']:ga,external['gate_b']:gb}
 if missing is not None:del mem[missing]
 reads=[];equal=above=None
 for _ in range(20):
  i=table[pc];n=i.address+i.size;m=i.mnemonic;op=i.operands
  if visits is not None:visits.add(pc)
  if m in ('endbr64','nop'):pass
  elif m=='lea':
   assert op[0].type==X86_OP_REG and op[1].type==X86_OP_MEM and op[1].mem.base==X86_REG_RIP
   regs[i.reg_name(op[0].reg)]=n+op[1].mem.disp
  elif m=='cmp':
   assert op[1].type==X86_OP_IMM
   if op[0].type==X86_OP_MEM:
    assert op[0].size==1 and not op[0].mem.index
    a=regs[i.reg_name(op[0].mem.base)]+op[0].mem.disp;v=mem[a];reads.append(a)
   else:
    assert op[0].type==X86_OP_REG and op[0].size==8;v=regs[i.reg_name(op[0].reg)]
   equal=v==op[1].imm;above=v>op[1].imm
  elif m in ('je','jne','ja','jae'):
   assert equal is not None and above is not None
   take={'je':equal,'jne':not equal,'ja':above,'jae':above or equal}[m]
   if edges is not None:edges.add((pc,take))
   if take:n=op[0].imm
  elif m=='xor':
   assert i.op_str=='eax, eax';regs['rax']=0
  elif m=='ret':return regs['rax'],reads
  else:raise AssertionError(('unsupported',m))
  pc=n
 raise AssertionError('instruction budget')
work=ROOT/'work/worker46-prof-links';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
flags=['--edition=2021','-C','opt-level=2','-C','relocation-model=pic']
def compile_obj(src,out):subprocess.run(['rustc',*flags,'--crate-type=lib','--emit=obj',str(src),'-o',str(out)],check=True,cwd=ROOT)
for k in (1,2):compile_obj(HERE/'model.rs',work/f'model{k}.o')
obj=(work/'model1.o').read_bytes();assert obj==(work/'model2.o').read_bytes()
def parse_obj(b):
 elf=ELFFile(io.BytesIO(b));st=elf.get_section_by_name('.symtab');syms={s.name:s for s in st.iter_symbols() if s.name}
 assert {n for n,s in syms.items() if s['st_shndx']=='SHN_UNDEF'}==set(external)
 def contents(name):
  sym=syms[name];sec=elf.get_section(sym['st_shndx']);start=sym['st_value'];size=sym['st_size'];data=sec.data()[start:start+size];rs=[]
  for rsec in elf.iter_sections():
   if rsec['sh_type']=='SHT_RELA' and rsec['sh_info']==sym['st_shndx']:
    for r in rsec.iter_relocations():
     if start<=r['r_offset']<start+size:
      rs.append((r['r_offset']-start,r['r_info_type'],st.get_symbol(r['r_info_sym']).name,r['r_addend']))
  return data,rs
 return contents
contents=parse_obj(obj)
data_records={n:contents(n) for n in objects}
def compare(records):
 assert set(records)==set(objects);count=0
 for name,(a,n) in objects.items():
  data,rs=records[name];assert len(data)==n
  target=bytearray(read(a,n));placed=bytearray(data);actual={}
  for off,kind,symbol,addend in rs:
   assert kind==1 and 0<=off and off+8<=n and off not in actual
   actual[off]=placements[symbol]+addend
  expected={slot-a:v for slot,(v,_) in rel.items() if a<=slot<a+n}
  assert actual==expected,('pointer links',name)
  for off,v in actual.items():struct.pack_into('<Q',placed,off,v);struct.pack_into('<Q',target,off,v)
  assert placed==target and data==read(a,n),('storage',name)
  count+=len(rs)
 return count
assert compare(data_records)==14
source_code=[]
for name,a,root,bound in callbacks:
 data,rs=contents(name);ins=list(md.disasm(data,0));assert sum(i.size for i in ins)==len(data)
 assert not any(i.mnemonic=='call' for i in ins)
 expected={'gate_a','gate_b','bins_root' if bound==35 else 'lextents_root'}
 assert {s for _,_,s,_ in rs}==expected
 source_code.append(dict(symbol=name,size=len(data),sha256=sha(data),raw_equal=data==read(a,51),relocations=rs,instructions=[(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str) for i in ins]))
# Every possible gate-byte value, all three conditional branch boundaries,
# high-bit unsigned indices, both returned roots, and all rejection exits.
pairs=sorted({(a,b) for a in range(256) for b in [0,1,2,255]}|{(a,b) for a in [0,1,255] for b in range(256)})
indices=[0,1,34,35,36,194,195,196,2**32-1,2**32,2**63,2**64-1]
cases=[(a,b,i) for a,b in pairs for i in indices]
visits=[set(),set()];edges=[set(),set()];expected=[];traces=set()
for a,b,i in cases:
 row=[]
 for k,prog in enumerate(programs):
  value,reads=evaluate(prog,a,b,i,visits[k],edges[k]);assert value in (0,callbacks[k][2]);row.append(int(value!=0))
  assert reads==[external['gate_a']]+([external['gate_b']] if a else [])
  traces.add(tuple(reads))
 expected.append('%d %d'%tuple(row))
for k,prog in enumerate(programs):
 assert visits[k]=={i.address for i in prog if i.mnemonic!='nop'}
 assert edges[k]=={(i.address,b) for i in prog if i.mnemonic in ('je','jne','ja') for b in (False,True)}
input_text=''.join(f'{a} {b} {i}\n' for a,b,i in cases)
def run_driver(src,name):
 out=work/name;subprocess.run(['rustc',*flags,'--cfg','driver',str(src),'-o',str(out)],check=True,cwd=ROOT)
 return subprocess.check_output([str(out)],input=input_text,text=True),sha(out.read_bytes())
output,h1=run_driver(HERE/'model.rs','driver1');output2,h2=run_driver(HERE/'model.rs','driver2')
assert output.splitlines()==expected and output2==output
controls=[]
def reject_data(label,records):
 try:compare(records)
 except (AssertionError,KeyError):controls.append(label)
 else:raise AssertionError(('accepted corruption',label))
for label,name,off in [('node tag','bins_root',0),('child count','bins_root',16),('last leaf field','lextents_leaves',79)]:
 data,rs=data_records[name];bad=bytearray(data);bad[off]^=1;test=dict(data_records);test[name]=(bytes(bad),rs);reject_data(label,test)
for label,mode in [('missing relocation','omit'),('callback FDE+1','shift'),('crossed descriptor callbacks','swap')]:
 name='bins_descriptor';data,rs=data_records[name];bad=list(rs)
 if mode=='omit':bad=[]
 elif mode=='shift':o,t,s,ad=bad[0];bad[0]=(o,t,s,ad+1)
 else:o,t,s,ad=bad[0];bad[0]=(o,t,'lextents_callback',ad)
 test=dict(data_records);test[name]=(data,bad);reject_data(label,test)
data,rs=data_records['bins_leaves'];bad=list(rs);o,t,symbol,ad=bad[0];bad[0]=(o,t,'accum',ad)
test=dict(data_records);test['bins_leaves']=(data,bad);reject_data('wrong leaf name relocation',test)
test=dict(data_records);data,rs=test['lextents_leaves'];test['lextents_leaves']=(data[:-1],rs);reject_data('truncated final record',test)
# Mutate actual decoded target branches, leaving the artifact untouched.
for k,prog in enumerate(programs):
 for branch in ['je','jne','ja']:
  target=next(i for i in prog if i.mnemonic==branch);blob=bytearray(read(callbacks[k][1],51));at=target.address-callbacks[k][1]
  blob[at]={'je':0x75,'jne':0x74,'ja':0x73}[branch]
  bad=list(md.disasm(bytes(blob),callbacks[k][1]));different=0
  for a,b,index in [(0,1,0),(1,0,0),(1,1,callbacks[k][3]),(1,1,callbacks[k][3]+1),(1,2,0)]:
   different+=evaluate(bad,a,b,index)[0]!=evaluate(prog,a,b,index)[0]
  assert different;controls.append(f'{callbacks[k][0]} {branch} mutation ({different} mismatches)')
# Short-circuit boundary: absent B is legal only when A is zero.
for prog in programs:
 assert evaluate(prog,0,1,0,missing=external['gate_b'])[0]==0
 for missing in [external['gate_a'],external['gate_b']]:
  try:evaluate(prog,1,1,0,missing=missing)
  except KeyError:pass
  else:raise AssertionError('missing mapped byte accepted')
controls.append('four required-read deletions rejected; two skipped-read controls passed')
# Actual Rust recompilation corruption, not expected-output editing.
mut=(HERE/'model.rs').read_text(encoding="utf-8").replace('index > 195','index >= 195');assert mut!=(HERE/'model.rs').read_text(encoding="utf-8")
(work/'bad.rs').write_text(mut, encoding="utf-8");badout,_=run_driver(work/'bad.rs','bad-driver')
assert badout!=output;controls.append('compiled Rust lextent equality rejected')
mut=(HERE/'model.rs').read_text(encoding="utf-8").replace('count:children.len()','count:children.len()+1');assert mut!=(HERE/'model.rs').read_text(encoding="utf-8")
(work/'bad-data.rs').write_text(mut, encoding="utf-8");compile_obj(work/'bad-data.rs',work/'bad-data.o');badcontents=parse_obj((work/'bad-data.o').read_bytes())
reject_data('compiled Rust child count rejected',{n:badcontents(n) for n in objects})
result=dict(target_sha256=SHA,baseline='b659f4b9efc79b7f76fd80ae79360d08b696bdea',compiler=version,capstone=capstone.__version__,python=sys.version.split()[0],flags=flags,object_sha256=sha(obj),paths=paths,code=code,source_code=source_code,objects=[dict(symbol=n,va=hex(a),file_offset=hex(offset(a)),size=size,bytes=read(a,size).hex(),source_relocations=data_records[n][1],target_relocations=[rr(slot) for slot in sorted(rel) if a<=slot<a+size]) for n,(a,size) in objects.items()],external_symbols={n:hex(a) for n,a in external.items()},cases=len(cases),output_sha256=sha(output.encode()),visited_instructions=[len(v) for v in visits],branch_edges=[len(e) for e in edges],data_bytes=272,data_relocations=14,controls=controls)
result=json.loads(json.dumps(result))
if '--record' in sys.argv:(HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
else:
 assert result==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'frozen observations changed'
 for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((HERE/name).read_bytes())==digest,('manifest',name)
print(json.dumps({k:result[k] for k in ['target_sha256','object_sha256','cases','output_sha256','visited_instructions','branch_edges','data_bytes','data_relocations','controls']},indent=2))
print('driver hashes (separate output paths):',h1,h2)
print('PASS: two object builds identical; two driver outputs agree; target never executed')
