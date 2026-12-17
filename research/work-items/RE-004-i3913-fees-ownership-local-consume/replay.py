#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Reads captured ELF as data only. Runs independently authored Rust tests only.
import hashlib, io, json, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x35c6260:0x35c63ed,0x36d3150:0x36d3211}
# Semantic witnesses; other instructions remain covered by complete body hashes,
# full decode and branch boundary checks, not claimed automatically understood.
FACTS={
0x35c626f:('movzx','edi, byte ptr [rsi + 0x80]'),
0x35c6276:('cmp','dil, 2'),0x35c627a:('je','0x35c6381'),
0x35c6280:('mov','rax, qword ptr [r14 + 0x30]'),
0x35c6284:('mov','rcx, qword ptr [r14 + 0x38]'),
0x35c6288:('mov','rsi, qword ptr [rax]'),0x35c628b:('sub','rsi, qword ptr [rcx]'),
0x35c628e:('jb','0x35c6390'),0x35c6294:('mov','r9, qword ptr [r14 + 0x20]'),
0x35c6298:('mov','rax, qword ptr [r14 + 0x28]'),
0x35c629c:('mov','r8, qword ptr [r14 + 0x40]'),
0x35c62a0:('lea','r10, [r14 + 0x48]'),0x35c62a4:('lea','r11, [r14 + 0x81]'),
0x35c62ab:('mov','rcx, qword ptr [r8]'),0x35c62ae:('mov','r8, qword ptr [r8 + 8]'),
0x35c62b2:('mov','r15, qword ptr [r10 + 0x30]'),
0x35c62bb:('movups','xmm0, xmmword ptr [r10]'),
0x35c62bf:('movups','xmm1, xmmword ptr [r10 + 0x10]'),
0x35c62c4:('movups','xmm2, xmmword ptr [r10 + 0x20]'),
0x35c62d7:('mov','byte ptr [rsp + 0x38], dil'),
0x35c62dc:('mov','edi, dword ptr [r11]'),0x35c62df:('mov','r10d, dword ptr [r11 + 3]'),
0x35c62e3:('mov','dword ptr [rsp + 0x39], edi'),
0x35c62e7:('mov','dword ptr [rsp + 0x3c], r10d'),
0x35c62ef:('movzx','edx, dl'),0x35c62f5:('push','r10'),0x35c62f7:('push','rax'),
0x35c62f8:('call','0x3ebfdb0'),0x35c6301:('mov','rax, qword ptr [r14]'),
0x35c6307:('sub','rdx, 3'),0x35c6310:('cmovae','rcx, rdx'),
0x35c6317:('je','0x35c6374'),0x35c6319:('cmp','rcx, 1'),
0x35c631f:('cmp','eax, 2'),0x35c6324:('mov','rsi, qword ptr [r14 + 8]'),
0x35c6328:('test','rsi, rsi'),0x35c632d:('mov','rdi, qword ptr [r14 + 0x10]'),
0x35c6335:('mov','r15, qword ptr [r14 + 8]'),
0x35c6339:('mov','r14, qword ptr [r14 + 0x10]'),0x35c6348:('call','rax'),
0x35c6357:('tzcnt','rcx, rax'),0x35c635e:('cmp','rax, rsi'),
0x35c6361:('cmova','edx, ecx'),0x35c6364:('cmp','rax, 0x11'),
0x35c6368:('cmovae','edx, ecx'),0x35c6374:('mov','rax, rbx'),
0x35c63da:('call','0x36d3150'),
0x36d315b:('sub','rdx, 3'),0x36d3164:('cmovae','rcx, rdx'),
0x36d316b:('je','0x36d31d6'),0x36d316d:('cmp','rcx, 1'),
0x36d3173:('cmp','eax, 2'),0x36d3178:('mov','rsi, qword ptr [rdi + 8]'),
0x36d3192:('mov','rbx, qword ptr [rdi + 8]'),
0x36d3196:('mov','r15, qword ptr [rdi + 0x10]'),
0x36d31a5:('call','rax'),0x36d31ae:('je','0x36d31d6'),
0x36d31b4:('tzcnt','rcx, rax'),0x36d31be:('cmova','edx, ecx'),
0x36d31c1:('cmp','rax, 0x11'),0x36d31c5:('cmovae','edx, ecx'),
0x36d31df:('mov','rsi, qword ptr [r15 + 8]'),
0x36d31ec:('tzcnt','rcx, rax'),0x36d31f6:('cmova','edx, ecx'),
0x36d31f9:('cmp','rax, 0x11'),0x36d31fd:('cmovae','edx, ecx'),
0x36d320c:('call','0x63f0a50'),
}
def need(ok,why):
 if not ok: raise ValueError(why)
def digest(b): return hashlib.sha256(b).hexdigest()
def decode(b,a):
 c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True
 return list(c.disasm(b,a))
def assert_facts(ins,wants):
 actual={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,w in wants.items():need(actual.get(a)==w,f'instruction {a:#x}: {actual.get(a)} != {w}')
def collect():
 image=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(digest(image)==SHA,'target identity')
 elf=ELFFile(io.BytesIO(image));sections=list(elf.iter_sections())
 def read(a,n):
  for s in sections:
   if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    o=s['sh_offset']+a-s['sh_addr'];return image[o:o+n]
  raise ValueError('unmapped range')
 fdes={f['initial_location']:f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 def reloc(a):
  r=rels[a];need(r['r_info_type']==8,'expected RELATIVE');return r['r_addend']
 def lsda(f):
  begin=pos=f.lsda_pointer
  def byte():
   nonlocal pos
   v=read(pos,1)[0];pos+=1;return v
  def uleb():
   v=0;shift=0
   while True:
    b=byte();v|=(b&127)<<shift
    if b<128:return v
    shift+=7;need(shift<64,'ULEB')
  need(byte()==255,'LPStart');t=byte()
  if t!=255:uleb()
  need(byte()==1,'call-site format');length=uleb();end=pos+length;rows=[]
  while pos<end:
   start,n,landing,action=uleb(),uleb(),uleb(),uleb();base=f['initial_location']
   rows.append({'start':hex(base+start),'end':hex(base+start+n),'landing':hex(base+landing) if landing else None,'action':action})
  need(pos==end,'LSDA boundary')
  return {'va':hex(begin),'raw':read(begin,end-begin).hex(),'rows':rows}
 bodies={};functions=[];edges=[];selected=[];allins=[];tables={};corruptions=[]
 for a,z in BOUNDS.items():
  f=fdes[a];need(a+f['address_range']==z,'FDE extent');b=read(a,z-a);bodies[a]=b
  ins=decode(b,a);allins+=ins;need(sum(i.size for i in ins)==len(b),'complete decode')
  ips={i.address for i in ins};tables[hex(a)]=lsda(f)
  functions.append({'start':hex(a),'end':hex(z),'sha256':digest(b),'instructions':len(ins)})
  for i in ins:
   if i.mnemonic=='call' or i.group(capstone.CS_GRP_JUMP):
    row={'site':hex(i.address),'op':i.mnemonic,'operand':i.op_str};o=i.operands[0]
    if o.type==X86_OP_IMM:
     row['target']=hex(o.imm)
     if i.group(capstone.CS_GRP_JUMP):need(not a<=o.imm<z or o.imm in ips,'branch boundary')
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     slot=i.address+i.size+o.mem.disp;row.update(slot=hex(slot),target=hex(reloc(slot)))
    edges.append(row)
   if i.address in FACTS:
    selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip())
  # Every typed witness must reject a real changed instruction byte.
  for i in ins:
   if i.address in FACTS:
    bad=bytearray(i.bytes);bad[-1]^=1
    try:assert_facts(decode(bytes(bad),i.address),{i.address:FACTS[i.address]})
    except ValueError:corruptions.append(hex(i.address))
    else:raise ValueError('byte mutation escaped')
 assert_facts(allins,FACTS)
 # Direct callers and their original instruction bytes, without a broad xref census.
 callers=[]
 for a in [0x3b88e10,0x35cafc3]:
  i=decode(read(a,5),a)[0];need((i.mnemonic,i.op_str)==('call','0x35c6260'),'caller edge')
  callers.append({'site':hex(a),'bytes':i.bytes.hex(),'target':'0x35c6260'})
 slots={hex(a):hex(reloc(a)) for a in [0x64df4a0,0x64df830,0x64df848,0x64df4c0]}
 need(slots=={'0x64df4a0':'0x635de30','0x64df830':'0x1680c10','0x64df848':'0x1681e40','0x64df4c0':'0x1680cab'},'dependency identities')
 for owner,call,landing in [(0x35c6260,0x35c62f8,0x35c63d4),(0x35c6260,0x35c6388,0x35c63d4),(0x35c6260,0x35c6397,0x35c63d4),(0x35c6260,0x35c6348,0x35c639f),(0x36d3150,0x36d31a5,0x36d31dc)]:
  rows=[r for r in tables[hex(owner)]['rows'] if int(r['start'],16)<=call<int(r['end'],16)]
  need(len(rows)==1 and rows[0]['landing']==hex(landing),'cleanup landing')
 # Reading boundary controls fail rather than silently shortening a body.
 for a,z in BOUNDS.items():
  need(fdes[a]['address_range']!=z-a-1,'short FDE control')
 record={'target_sha256':SHA,'functions':functions,'callers':callers,'edges':edges,'relocations':slots,'lsda':tables,'facts':len(FACTS),'byte_corruptions_rejected':len(corruptions),'normalization_masks':[]}
 return record,'va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n',bodies

def build_compare(bodies):
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='fees-local-',dir=ROOT/'work') as d:
  tmp=Path(d);objs=[];source=HERE/'local_consume.rs'
  version=subprocess.check_output(['rustc','--version'],text=True).strip()
  need(version.startswith('rustc 1.95.0 '),'pinned compiler')
  for name in ['one','two']:
   p=tmp/name;p.mkdir();obj=p/'candidate.o'
   subprocess.run(['rustc','--edition=2021','--crate-type=lib','--crate-name=fees_local_consume','--emit=obj','-Copt-level=3','-Cpanic=unwind','-Ccodegen-units=1','-Ctarget-cpu=x86-64','--remap-path-prefix',str(ROOT)+'=/repo',str(source),'-o',str(obj)],check=True)
   objs.append(obj.read_bytes())
  need(objs[0]==objs[1],'two-build reproducibility')
  e=ELFFile(io.BytesIO(objs[0]));symtab=e.get_section_by_name('.symtab');rows=[]
  for symbol,a in [('consume',0x35c6260),('cleanup',0x36d3150)]:
   sym=symtab.get_symbol_by_name(symbol)[0];s=e.get_section(sym['st_shndx']);start=sym['st_value'];b=s.data()[start:start+sym['st_size']]
   rows.append({'symbol':symbol,'target':hex(a),'target_bytes':len(bodies[a]),'source_bytes':len(b),'source_sha256':digest(b),'raw_equal':b==bodies[a],'comparison':'extent-mismatch' if len(b)!=len(bodies[a]) else 'equal-extent','normalization_masks':[]})
  binary=tmp/'tests'
  subprocess.run(['rustc','--edition=2021','--test',str(source),'-o',str(binary)],check=True)
  subprocess.run([str(binary),'--test-threads=1'],check=True)
  return {'compiler':version,'source_sha256':digest(source.read_bytes()),'object_sha256':digest(objs[0]),'two_build_objects_equal':True,'comparisons':rows}

def main():
 record,raw,bodies=collect()
 need(record==json.loads((HERE/'observations.json').read_text()),'stored observations')
 need(raw==(HERE/'selected.tsv').read_text(),'stored original bytes')
 comparison=build_compare(bodies)
 need(comparison==json.loads((HERE/'comparison.json').read_text()),'stored source comparison')
 print(json.dumps({'static':'PASS','FDE_bytes':sum(map(len,bodies.values())),'facts':len(FACTS),'corruptions':record['byte_corruptions_rejected'],'source_comparison':comparison},indent=2))
if __name__=='__main__':main()
