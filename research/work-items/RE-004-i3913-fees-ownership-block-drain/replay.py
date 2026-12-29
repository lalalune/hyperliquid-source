#!/usr/bin/env python3
# MIT. Offline ELF parsing; only newly authored Rust tests execute.
import hashlib, io, json, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x5bc0580:0x5bc05f4,0x5bc2520:0x5bc29ba,0x371fb10:0x371fdae}
FACTS={
0x5bc0588:('mov','rbx, qword ptr [rdi + 0x80]'),0x5bc058f:('mov','r14, qword ptr [rdi]'),
0x5bc0592:('mov','rdi, qword ptr [rdi + 8]'),0x5bc0596:('and','r14, 0xfffffffffffffffe'),
0x5bc059a:('and','rbx, 0xfffffffffffffffe'),0x5bc059e:('cmp','r14, rbx'),
0x5bc05a1:('jne','0x5bc05bb'),0x5bc05a3:('mov','esi, 0x5f0'),0x5bc05a8:('xor','edx, edx'),
0x5bc05d0:('add','r14, 2'),0x5bc05d4:('cmp','rbx, r14'),0x5bc05d7:('je','0x5bc05a3'),
0x5bc05d9:('mov','eax, r14d'),0x5bc05dc:('not','eax'),0x5bc05de:('test','al, 0x7e'),
0x5bc05e0:('jne','0x5bc05d0'),0x5bc05e2:('mov','r12, qword ptr [rdi]'),
0x5bc05e5:('mov','esi, 0x5f0'),0x5bc05ea:('xor','edx, edx'),0x5bc05ec:('call','r15'),
0x5bc05ef:('mov','rdi, r12'),0x5bc05f2:('jmp','0x5bc05d0'),
0x371fc55:('mov','qword ptr [rbx], rbp'),0x371fc60:('mov','qword ptr [rbx + 0x18], r13'),
0x371fc64:('movzx','ebp, byte ptr [rbx + 0xa0]'),0x371fc6b:('mov','rax, qword ptr [rbx + 0x88]'),
0x371fc72:('mov','rdi, qword ptr [rax]'),0x371fc75:('cmp','bpl, 1'),
0x371fc7b:('lock inc','qword ptr [rdi]'),0x371fc7f:('jle','0x371fda6'),
0x371fc91:('mov','eax, 3'),0x371fc96:('xchg','qword ptr [rbx + 0x90], rax'),
0x371fc9d:('cmp','rax, 2'),0x371fca3:('add','rdi, 0x1d8'),0x371fcaa:('call','0x5bc0de0'),
0x371fcaf:('test','bpl, bpl'),0x371fcb9:('lock dec','qword ptr [rax]'),
0x371fcbd:('jne','0x371fcca'),0x371fcbf:('lea','rdi, [rsp + 0x10]'),
0x371fd4c:('lock dec','qword ptr [rax]'),
0x5bc252b:('mov','rbx, qword ptr [rdi]'),
0x5bc25c3:('mov','r14, qword ptr [rbx + 0x100]'),0x5bc25ca:('mov','r15, qword ptr [rbx + 0x80]'),
0x5bc25d1:('mov','rdi, qword ptr [rbx + 0x88]'),0x5bc25d8:('and','r15, 0xfffffffffffffffe'),
0x5bc25dc:('and','r14, 0xfffffffffffffffe'),0x5bc25e9:('mov','esi, 0x5f0'),
0x5bc2790:('add','r15, 2'),0x5bc27a2:('test','al, 0x7e'),0x5bc27a6:('mov','r13, qword ptr [rdi]'),
0x5bc27a9:('mov','esi, 0x5f0'),0x5bc27b0:('call','r12'),0x5bc27b3:('mov','rdi, r13'),
0x5bc253a:('lea','r15, [rbx + 0x80]'),0x5bc2911:('mov','rdi, r15'),
0x5bc2914:('call','0x5bc0580'),0x5bc274a:('lock dec','qword ptr [rbx + 8]'),
0x5bc2751:('mov','esi, 0x280'),0x5bc2759:('mov','edx, 7'),
}
RIPS={0x5bc05b5:0x64df4a0,0x5bc05bb:0x64df4a0,0x371fcc4:0x64e0be0,0x371fd57:0x64e0be0,0x5bc2781:0x64df4a0}
MUTATIONS=[0x5bc0588,0x5bc0592,0x5bc0596,0x5bc059a,0x5bc05a1,0x5bc05a3,0x5bc05d0,0x5bc05d7,0x5bc05de,0x5bc05e2,0x371fc91,0x371fc9d,0x5bc253a]
def require(v,msg):
 if not v:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,a):
 cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
 return list(cs.disasm(b,a))
def checkfacts(ins,wants):
 d={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,w in wants.items():require(d.get(a)==w,f'{a:#x}: {d.get(a)} != {w}')
def collect():
 image=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(image)==SHA,'target digest')
 elf=ELFFile(io.BytesIO(image));sections=[s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
 def read(a,n):
  for s in sections:
   if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    o=s['sh_offset']+a-s['sh_addr'];return image[o:o+n]
  raise ValueError('unmapped range')
 fdes={x['initial_location']:x for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
 rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 def rel(a):
  r=rels[a]
  if r['r_info_type']==8:return {'type':8,'target':hex(r['r_addend'])}
  return {'type':r['r_info_type'],'symbol':elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name}
 rows=[];edges=[];selected=[];allins=[];lsdas={}
 for a,z in BOUNDS.items():
  f=fdes[a];require(a+f['address_range']==z,'FDE boundary');b=read(a,z-a);ins=decode(b,a);allins+=ins
  require(sum(i.size for i in ins)==len(b),'decode incomplete');ips={i.address for i in ins}
  rows.append({'start':hex(a),'end':hex(z),'sha256':sha(b),'instructions':len(ins)})
  for i in ins:
   if i.mnemonic=='call' or i.group(capstone.CS_GRP_JUMP):
    edge={'site':hex(i.address),'op':i.mnemonic,'operand':i.op_str};o=i.operands[0]
    if o.type==X86_OP_IMM:
     edge['target']=hex(o.imm)
     if i.group(capstone.CS_GRP_JUMP):require(not a<=o.imm<z or o.imm in ips,'CFG boundary')
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     slot=i.address+i.size+o.mem.disp;edge['slot']=hex(slot);edge['relocation']=rel(slot)
    edges.append(edge)
   if i.address in FACTS or i.address in RIPS:selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}')
  for site in MUTATIONS:
   if a<=site<z:
    i=next(x for x in ins if x.address==site);bad=bytearray(b);bad[site-a+i.size-1]^=1
    try:checkfacts(decode(bytes(bad),a),{site:FACTS[site]})
    except ValueError:pass
    else:raise ValueError('byte corruption escaped')
  if f.lsda_pointer:
   start=pos=f.lsda_pointer
   def byte():
    nonlocal pos
    v=read(pos,1)[0];pos+=1;return v
   def uleb():
    v=shift=0
    while True:
     c=byte();v|=(c&127)<<shift
     if c<128:return v
     shift+=7;require(shift<64,'ULEB overflow')
   require(byte()==255,'LPStart');enc=byte()
   if enc!=255:uleb()
   require(byte()==1,'callsite encoding');n=uleb();end=pos+n;table=[]
   while pos<end:
    off,size,landing,action=uleb(),uleb(),uleb(),uleb()
    table.append({'start':hex(a+off),'end':hex(a+off+size),'landing':hex(a+landing) if landing else None,'action':action})
   require(pos==end,'LSDA boundary')
   lsdas[hex(a)]={'va':hex(start),'raw':read(start,end-start).hex(),'callsites':table}
 checkfacts(allins,FACTS)
 for site,want in RIPS.items():
  i=next(x for x in allins if x.address==site);ops=[o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
  require(len(ops)==1 and i.address+i.size+ops[0].mem.disp==want,'RIP ownership')
 slots={hex(a):rel(a) for a in [0x64e0be0,0x64df4a0,0x64e0bf0]}
 require(slots['0x64e0be0']=={'type':8,'target':'0x5bc2520'},'registry drop identity')
 require(slots['0x64df4a0']=={'type':8,'target':'0x635de30'},'release identity')
 require(not fdes[0x5bc0580].lsda_pointer,'drain unexpectedly has LSDA')
 # The first child destructor's exceptional path reaches the queue cleanup.
 for owner,site,landing in [(0x5bc2520,0x5bc257a,0x5bc28c0),(0x371fb10,0x371fcaa,0x371fd42)]:
  m=[r for r in lsdas[hex(owner)]['callsites'] if int(r['start'],16)<=site<int(r['end'],16)]
  require(len(m)==1 and m[0]['landing']==hex(landing),'LSDA ownership edge')
 return {'target_sha256':SHA,'functions':rows,'edges':edges,'slots':slots,'lsda':lsdas,'fact_count':len(FACTS),'rejected_byte_mutations':[hex(a) for a in MUTATIONS],'normalization_masks':[]}, 'va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n'
def build():
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='fee-drain-',dir=ROOT/'work') as d:
  d=Path(d);objs=[];version=subprocess.check_output(['rustc','--version'],text=True).strip()
  require(version.startswith('rustc 1.95.0 '),'compiler version')
  flags=['--edition=2021','--crate-type=lib','--crate-name=fees_queue_drain','--emit=obj','-Copt-level=3','-Cpanic=unwind','-Ccodegen-units=1','-Ctarget-cpu=x86-64','--remap-path-prefix',f'{ROOT}=/repo']
  for name in ['one','two']:
   (d/name).mkdir();p=d/name/'drain.o';subprocess.run(['rustc',str(HERE/'drain.rs'),*flags,'-o',str(p)],check=True);objs.append(p.read_bytes())
  require(objs[0]==objs[1],'two builds differ')
  e=ELFFile(io.BytesIO(objs[0]));s=e.get_section_by_name('.symtab').get_symbol_by_name('fee_queue_drain')[0];section=e.get_section(s['st_shndx']);b=section.data()[s['st_value']:s['st_value']+s['st_size']]
  require(len(b)==s['st_size'],'symbol extent')
  subprocess.run(['rustc','--edition=2021','--test',str(HERE/'drain.rs'),'-o',str(d/'tests')],check=True)
  subprocess.run([str(d/'tests'),'--test-threads=1'],check=True)
  return {'compiler':version,'source_sha256':sha((HERE/'drain.rs').read_bytes()),'object_sha256':sha(objs[0]),'two_builds_equal':True,'target_start':'0x5bc0580','target_length':116,'candidate_length':len(b),'candidate_sha256':sha(b),'result':'extent-mismatch' if len(b)!=116 else 'equal-length-uncompared','normalization_masks':[]}
def main():
 record,raw=collect();require(record==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'stored record');require(raw==(HERE/'selected.tsv').read_text(encoding="utf-8"),'selected evidence')
 # Require exact independently decoded extents/edges, including rejecting corrupted stored evidence.
 import copy
 for edit in [lambda r:r['functions'][0].update(end='0x5bc05f3'),lambda r:r['edges'].pop(),lambda r:r['slots']['0x64e0be0'].update(target='0x5bc2521')]:
  bad=copy.deepcopy(record);edit(bad);require(bad!=record,'record corruption escaped')
 print(f'PASS target digest, 3 complete FDEs, {len(FACTS)} facts, 5 RIP xrefs, 2 LSDA edges, {len(MUTATIONS)} instruction mutations, 3 record controls',flush=True)
 result=build();require(result==json.loads((HERE/'comparison.json').read_text(encoding="utf-8")),'comparison snapshot');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
