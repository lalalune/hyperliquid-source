#!/usr/bin/env python3
"""Offline static evidence extraction. Does not load/execute/emulate the target."""
import hashlib, io, json, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x35cac10:0x35cb143,0x36d6d40:0x36d6e29,0x3717010:0x37172ec,0x371c310:0x371c56d}
# Exact typed instructions underpin the contract, not names assigned by a decompiler.
FACTS={
0x35cacab:('mov','qword ptr [rsp + 0x48], 3'),
0x35cad3d:('mov','qword ptr [rax + rsi], rbx'),
0x35cad46:('mov','qword ptr [rax + rsi + 8], r15'),
0x35cae2d:('mov','edx, 1'),0x35cae35:('call','0x3ebfdb0'),
0x35caedc:('xor','rcx, rdx'),0x35caee2:('xor','rsi, rbx'),
0x35caee5:('or','rsi, rcx'),0x35caee8:('je','0x35caf98'),
0x35caef1:('call','rax'),0x35caf20:('mov','rax, qword ptr [rsp + 0x48]'),
0x35caf32:('sub','rdx, 3'),0x35caf3b:('cmovae','rcx, rdx'),
0x35caf43:('je','0x35caf5a'),0x35caf45:('cmp','rcx, 2'),
0x35caf49:('jne','0x35cb029'),
0x35caf69:('mov','qword ptr [rdx], r8'),0x35caf82:('mov','qword ptr [rdx + 0x18], r8'),
0x35caf86:('mov','qword ptr [rdx + 0x20], rax'),0x35caf92:('mov','qword ptr [rdx + 0x38], rcx'),
0x35cafa5:('mov','edx, 0xa8'),0x35cafbe:('mov','edx, 1'),
0x35cafc3:('call','0x35c6260'),0x35cafff:('movups','xmmword ptr [rax + 0x20], xmm0'),
0x35cb003:('movups','xmmword ptr [rax + 0x30], xmm1'),
0x36d6d4b:('sub','rdx, 3'),0x36d6d4f:('mov','ecx, 1'),
0x36d6d54:('cmovae','rcx, rdx'),0x36d6d5b:('je','0x36d6dee'),
0x36d6d65:('jne','0x36d6daa'),0x36d6d67:('cmp','eax, 2'),
0x36d6d6c:('mov','rsi, qword ptr [rdi + 8]'),0x36d6d75:('mov','rax, qword ptr [rdi + 0x10]'),
0x36d6d8a:('cmp','dword ptr [rdi + 0x20], 2'),
0x36d6d90:('mov','rsi, qword ptr [rdi + 0x28]'),0x36d6d99:('mov','rdi, qword ptr [rdi + 0x30]'),
0x36d6daa:('mov','rbx, qword ptr [rdi + 8]'),0x36d6dae:('mov','r15, qword ptr [rdi + 0x10]'),
0x36d6dbd:('call','rax'),0x36d6dcc:('tzcnt','rcx, rax'),
0x36d6dd3:('cmp','rax, rsi'),0x36d6dd6:('cmova','edx, ecx'),
0x36d6dd9:('cmp','rax, 0x11'),0x36d6ddd:('cmovae','edx, ecx'),
0x371702a:('mov','byte ptr [rdi + 0x100], 2'),0x3717033:('je','0x3717239'),
0x3717110:('mov','rdx, qword ptr fs:[rax]'),0x3717117:('je','0x371721e'),
0x371712a:('call','0x35cac10'),0x3717180:('call','0x36d6d40'),
0x3717185:('mov','qword ptr [rbx], r14'),0x37171a8:('mov','qword ptr [rbx + 0x38], rax'),
0x37172e1:('mov','r14d, 5'),0x37172e7:('jmp','0x371717d'),
0x371c329:('mov','byte ptr [rdi + 0x108], 2'),0x371c332:('je','0x371c4dd'),
0x371c412:('mov','rdx, qword ptr fs:[rax]'),0x371c419:('je','0x371c4c2'),
0x371c42c:('call','0x35cac10'),0x371c482:('call','0x36d6d40'),
0x371c487:('mov','qword ptr [rbx], r14'),0x371c4aa:('mov','qword ptr [rbx + 0x38], rax'),
0x371c562:('mov','r14d, 5'),0x371c568:('jmp','0x371c47f'),
}
RANGES=[(0x35caed9,0x35caef5),(0x35caf20,0x35caf98),(0x35cafa0,0x35cb007),
        (0x36d6d45,0x36d6dee),(0x371712f,0x37171ac),(0x371c431,0x371c4b7)]
def require(ok,msg):
 if not ok: raise ValueError(msg)
def h(b): return hashlib.sha256(b).hexdigest()
def decode(b,a):
 cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
 return list(cs.disasm(b,a))
def check_facts(ins,facts):
 lookup={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,want in facts.items():require(lookup.get(a)==want,f'fact {a:#x}')
def collect():
 image=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(h(image)==SHA,'digest')
 elf=ELFFile(io.BytesIO(image));secs=[s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS']
 def read(a,n):
  for s in secs:
   if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    off=s['sh_offset']+a-s['sh_addr'];return image[off:off+n]
  raise ValueError('unmapped range')
 entries=[x for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)]
 fdes={x['initial_location']:x['initial_location']+x['address_range'] for x in entries}
 rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 def relocation(a):
  r=rel[a]
  return {'type':r['r_info_type'],'target':hex(r['r_addend'])} if r['r_info_type']==8 else {'type':r['r_info_type'],'symbol':elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name}
 rows=[];edges=[];raw=[];allins=[];controls=[]
 for a,z in BOUNDS.items():
  require(fdes[a]==z,'FDE boundary');b=read(a,z-a);ins=decode(b,a);allins+=ins
  require(sum(i.size for i in ins)==len(b),'complete decode');ips={i.address for i in ins}
  rows.append({'start':hex(a),'end':hex(z),'sha256':h(b),'instructions':len(ins),'bytes':len(b)})
  for i in ins:
   if i.mnemonic=='call' or i.group(capstone.CS_GRP_JUMP):
    row={'site':hex(i.address),'owner':hex(a),'op':i.mnemonic,'operand':i.op_str};o=i.operands[0]
    if o.type==X86_OP_IMM:
     row['target']=hex(o.imm)
     if i.group(capstone.CS_GRP_JUMP):require(not a<=o.imm<z or o.imm in ips,'CFG boundary')
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     slot=i.address+i.size+o.mem.disp;row['slot']=hex(slot);row['relocation']=relocation(slot)
    edges.append(row)
   if i.address in FACTS or any(lo<=i.address<hi for lo,hi in RANGES):raw.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}')
  # Actual altered instruction bytes must fail the typed semantic assertion.
  for site in [0x35cae2d,0x36d6d4b,0x36d6d67,0x36d6d8a,0x36d6dd9,0x371702a,0x371c329,0x371c562]:
   if a<=site<z:
    i=next(i for i in ins if i.address==site);bad=bytearray(b);bad[site-a+i.size-1]^=1
    try:check_facts(decode(bytes(bad),a),{site:FACTS[site]})
    except ValueError:controls.append(hex(site))
    else:raise ValueError('mutation escaped')
 check_facts(allins,FACTS)
 i=next(i for i in allins if i.address==0x35cad36);o=i.operands[1]
 require(i.mnemonic=='lea' and o.mem.base==X86_REG_RIP and i.address+i.size+o.mem.disp==0x371fb10,'queued callback xref')
 locations=[]
 for a in (0x6465548,0x6465578,0x6465590,0x64655a8):
  b=read(a,24);r=relocation(a);n=int.from_bytes(b[8:16],'little')
  locations.append({'va':hex(a),'path':read(int(r['target'],16),n).decode(),'line':int.from_bytes(b[16:20],'little'),'column':int.from_bytes(b[20:24],'little')})
 require(relocation(0x64df4a0)=={'type':8,'target':'0x635de30'},'release slot')
 # LSDA call-site tables; action/type interpretation remains outside scope.
 lsdas=[]
 for fde in entries:
  start=fde['initial_location']
  if start not in BOUNDS:continue
  a=fde.lsda_pointer; pos=a
  def byte():
   nonlocal pos
   v=read(pos,1)[0];pos+=1;return v
  def uleb():
   v=0;shift=0
   while True:
    n=byte();v|=(n&127)<<shift
    if n<128:return v
    shift+=7;require(shift<64,'ULEB bound')
  require(byte()==255,'LPStart encoding')
  type_encoding=byte()
  if type_encoding!=255:uleb()
  require(byte()==1,'call-site ULEB encoding')
  length=uleb();end=pos+length;callsites=[]
  while pos<end:
   off,size,landing,action=uleb(),uleb(),uleb(),uleb()
   callsites.append({'start':hex(start+off),'end':hex(start+off+size),'landing':hex(start+landing) if landing else None,'action':action})
  require(pos==end,'LSDA table bounds')
  lsdas.append({'owner':hex(start),'va':hex(a),'header_and_callsite_bytes':read(a,end-a).hex(),'callsites':callsites})
 for owner,site,landing in [(0x3717010,0x371712a,0x37172a7),(0x371c310,0x371c42c,0x371c528),(0x36d6d40,0x36d6dbd,0x36d6df4)]:
  table=next(x for x in lsdas if int(x['owner'],16)==owner)
  matches=[r for r in table['callsites'] if int(r['start'],16)<=site<int(r['end'],16)]
  require(len(matches)==1 and matches[0]['landing']==hex(landing),'LSDA call landing')
 result={'lsda_callsite_tables':lsdas,'target_sha256' :SHA,'functions':rows,'edges':edges,'locations':locations,'facts':len(FACTS),'mutated_instruction_controls':controls,'normalization_masks':[],'target_execution':False}
 return result,'va\tbytes\tmnemonic\toperands\n'+'\n'.join(raw)+'\n'
def main():
 record,raw=collect()
 if '--write' in sys.argv:
  (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(HERE/'selected.tsv').write_text(raw, encoding="utf-8")
 else:
  require(record==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'stored evidence mismatch')
  require(raw==(HERE/'selected.tsv').read_text(encoding="utf-8"),'raw mismatch')
 print(json.dumps({'status':'PASS','capstone':capstone.__version__,'fdes':len(record['functions']),'bytes':sum(r['bytes'] for r in record['functions']),'edges':len(record['edges']),'facts':record['facts'],'rejected_byte_mutations':len(record['mutated_instruction_controls']),'scope':'static evidence only'}))
if __name__=='__main__':main()
