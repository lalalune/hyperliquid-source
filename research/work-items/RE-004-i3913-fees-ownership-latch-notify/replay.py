#!/usr/bin/env python3
# MIT. Static decoding only; never loads, executes or emulates captured code.
import hashlib, io, json, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x3716780:0x37168b1,0x36ce7a0:0x36ce7f2,0x5c9f140:0x5c9f14e,0x371c310:0x371c56d}
FACTS={
0x371678d:('mov','ecx, 1'),0x3716792:('xor','eax, eax'),
0x3716794:('lock cmpxchg','dword ptr [rdi], ecx'),0x3716798:('jne','0x371680b'),
0x37167a4:('shl','rax, 1'),0x37167aa:('jne','0x3716816'),
0x37167ac:('xor','ebp, ebp'),0x37167ae:('movzx','eax, byte ptr [rbx + 4]'),
0x37167b4:('jne','0x371682a'),0x37167b6:('mov','byte ptr [rbx + 5], 1'),
0x37167ba:('lea','rsi, [rbx + 8]'),0x37167be:('lock inc','dword ptr [rbx + 8]'),
0x37167c2:('xor','r15d, r15d'),0x37167c5:('mov','edi, 0xca'),
0x37167ca:('mov','edx, 0x81'),0x37167cf:('mov','ecx, 0x7fffffff'),
0x37167dc:('test','bpl, bpl'),0x37167df:('jne','0x37167f7'),
0x37167e1:('movabs','rax, 0x7fffffffffffffff'),0x37167ee:('test','rcx, rax'),
0x37167f1:('jne','0x371687f'),0x37167f7:('xchg','dword ptr [rbx], r15d'),
0x37167fa:('cmp','r15d, 2'),0x37167fe:('je','0x371685b'),
0x371680b:('mov','rdi, rbx'),0x3716814:('jmp','0x371679a'),
0x371681c:('mov','ebp, eax'),0x371681e:('xor','bpl, 1'),
0x3716828:('je','0x37167b6'),0x371682a:('mov','qword ptr [rsp + 8], rbx'),
0x371682f:('mov','byte ptr [rsp + 0x10], bpl'),0x371684e:('mov','esi, 0x2b'),
0x3716859:('ud2',''),0x371685b:('mov','edi, 0xca'),
0x3716860:('mov','rsi, rbx'),0x3716863:('mov','edx, 0x81'),
0x3716868:('mov','ecx, 1'),0x3716887:('jne','0x37167f7'),
0x371688d:('mov','byte ptr [rbx + 4], 1'),0x3716891:('jmp','0x37167f7'),
0x3716899:('lea','rdi, [rsp + 8]'),0x371689e:('call','0x36ce7a0'),
0x37168a6:('call','0x63f0a50'),
0x36ce7a1:('mov','rbx, qword ptr [rdi]'),0x36ce7a4:('cmp','byte ptr [rdi + 8], 0'),
0x36ce7a8:('jne','0x36ce7bc'),0x36ce7b4:('shl','rax, 1'),
0x36ce7ba:('jne','0x36ce7e2'),0x36ce7bc:('xor','eax, eax'),
0x36ce7be:('xchg','dword ptr [rbx], eax'),0x36ce7c0:('cmp','eax, 2'),
0x36ce7c3:('je','0x36ce7c7'),0x36ce7c7:('mov','edi, 0xca'),
0x36ce7cc:('mov','rsi, rbx'),0x36ce7cf:('mov','edx, 0x81'),
0x36ce7d4:('mov','ecx, 1'),0x36ce7ea:('jne','0x36ce7bc'),
0x36ce7ec:('mov','byte ptr [rbx + 4], 1'),
0x5c9f140:('cmp','qword ptr fs:[0xfffffffffffffba0], 0'),0x5c9f14a:('sete','al'),
0x371c482:('call','0x36d6d40'),0x371c4aa:('mov','qword ptr [rbx + 0x38], rax'),
0x371c4ae:('mov','rdi, qword ptr [rbx + 0x40]'),0x371c4b2:('call','0x3716780'),
}
MUTATIONS=[0x371678d,0x37167b6,0x37167be,0x37167cf,0x37167fa,0x3716868,0x371688d,0x36ce7a4,0x36ce7c0,0x5c9f140,0x371c4ae]
def require(ok,why):
 if not ok: raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,a):
 cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
 return list(cs.disasm(b,a))
def facts(ins,wants):
 actual={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,w in wants.items():require(actual.get(a)==w,f'instruction {a:#x}: {actual.get(a)} != {w}')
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
 rows=[];edges=[];selected=[];mutations=[];allins=[]
 for a,z in BOUNDS.items():
  f=fdes[a];require(a+f['address_range']==z,'FDE boundary'); b=read(a,z-a);ins=decode(b,a);allins+=ins
  require(sum(i.size for i in ins)==len(b),'incomplete decode'); ips={i.address for i in ins}
  rows.append({'start':hex(a),'end':hex(z),'sha256':sha(b),'instructions':len(ins)})
  for i in ins:
   if i.mnemonic=='call' or i.group(capstone.CS_GRP_JUMP):
    edge={'site':hex(i.address),'op':i.mnemonic,'operand':i.op_str};o=i.operands[0]
    if o.type==X86_OP_IMM:
     edge['target']=hex(o.imm)
     if i.group(capstone.CS_GRP_JUMP): require(not a<=o.imm<z or o.imm in ips,'branch boundary')
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     slot=i.address+i.size+o.mem.disp;edge['slot']=hex(slot);edge['relocation']=rel(slot)
    edges.append(edge)
   if i.address in FACTS:selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip())
  for site in MUTATIONS:
   if a<=site<z:
    i=next(x for x in ins if x.address==site);bad=bytearray(b);bad[site-a+i.size-1]^=1
    try:facts(decode(bytes(bad),a),{site:FACTS[site]})
    except ValueError:mutations.append(hex(site))
    else:raise ValueError('byte mutation escaped')
 facts(allins,FACTS)
 slots={hex(a):rel(a) for a in [0x64e06a8,0x64e06b0,0x64e06b8,0x64dfe90,0x64df6a0,0x64df4c0]}
 require(slots['0x64e06b8']=={'type':6,'symbol':'syscall'},'wake import')
 require(slots['0x64e06b0']=={'type':8,'target':'0x5c9f140'},'TLS predicate')
 require(slots['0x64e06a8']=={'type':8,'target':'0x5c843b0'},'slow lock')
 # Assert exact RIP slots at semantic call sites, and data load ownership.
 for site,want in [(0x37167d6,0x64e06b8),(0x3716879,0x64e06b8),(0x36ce7dc,0x64e06b8),(0x371680e,0x64e06a8),(0x3716816,0x64e06b0),(0x371687f,0x64e06b0),(0x36ce7e2,0x64e06b0),(0x371679a,0x64dfe90),(0x36ce7aa,0x64dfe90),(0x3716842,0x6468f30)]:
  i=next(x for x in allins if x.address==site);ops=[o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
  require(len(ops)==1 and i.address+i.size+ops[0].mem.disp==want,'RIP xref')
 a=0x6468f30;b=read(a,24);location={'va':hex(a),'bytes':b.hex(),'relocation':rel(a),'path':read(int(rel(a)['target'],16),int.from_bytes(b[8:16],'little')).decode(),'line':int.from_bytes(b[16:20],'little'),'column':int.from_bytes(b[20:24],'little')}
 require(location['path'].endswith('/rayon-core/src/latch.rs') and (location['line'],location['column'])==(267,42),'owner location')
 require(read(0x79dbe4,43)==b'called `Result::unwrap()` on an `Err` value','poison error')
 a=fdes[0x3716780].lsda_pointer;pos=a
 def byte():
  nonlocal pos
  b=read(pos,1)[0];pos+=1;return b
 def uleb():
  v=0;shift=0
  while True:
   b=byte();v|=(b&127)<<shift
   if b<128:return v
   shift+=7;require(shift<64,'ULEB bounds')
 require(byte()==255,'LPStart');enc=byte()
 if enc!=255:uleb()
 require(byte()==1,'call-site encoding');length=uleb();end=pos+length;table=[]
 while pos<end:
  off,size,landing,action=uleb(),uleb(),uleb(),uleb()
  table.append({'start':hex(0x3716780+off),'end':hex(0x3716780+off+size),'landing':hex(0x3716780+landing) if landing else None,'action':action})
 require(pos==end,'LSDA boundary')
 matches=[r for r in table if int(r['start'],16)<=0x3716853<int(r['end'],16)]
 require(len(matches)==1 and matches[0]['landing']=='0x3716896','poison unwind landing')
 result={'target_sha256':SHA,'functions':rows,'edges':edges,'slots':slots,'location':location,'lsda':{'va':hex(a),'raw':read(a,end-a).hex(),'callsites':table},'fact_count':len(FACTS),'rejected_byte_mutations':mutations,'normalization_masks':[],'target_execution':False}
 return result,'va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n'
def main():
 record,raw=collect()
 require(record==json.loads((HERE/'observations.json').read_text()),'stored observations')
 require(raw==(HERE/'selected.tsv').read_text(),'stored selected bytes')
 # Alter record boundaries, relocation identity, and a CFG edge independently.
 import copy
 for label,edit in [('extent',lambda r:r['functions'][0].update(end='0x37168b0')),('relocation',lambda r:r['slots']['0x64e06b8'].update(symbol='wrong')),('CFG',lambda r:r['edges'].pop())]:
  altered=copy.deepcopy(record);edit(altered)
  try:require(altered==record,'stored observations')
  except ValueError:pass
  else:raise ValueError(label+' corruption escaped')
 print(f"PASS static: {len(BOUNDS)} FDEs (2 new, 2 context); {len(FACTS)} instruction facts; {len(MUTATIONS)} byte corruptions rejected; 3 record controls",flush=True)
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='fees-latch-',dir=ROOT/'work') as d:
  binary=Path(d)/'model'
  subprocess.run(['rustc','--edition=2021','--test',str(HERE/'latch_model.rs'),'-o',str(binary)],check=True)
  subprocess.run([str(binary),'--test-threads=1'],check=True)
if __name__=='__main__':main()
