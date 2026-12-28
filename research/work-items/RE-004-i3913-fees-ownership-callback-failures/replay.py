#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# No target loading, execution or emulation; only authored Rust tests execute.
import copy, hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BOUNDS={0x371fb10:0x371fdae,0x5bbf660:0x5bbf679}
FACTS={
0x371fb38:('movzx','edx, byte ptr [rbx + 0x80]'),0x371fb3f:('mov','byte ptr [rbx + 0x80], 2'),
0x371fb46:('cmp','dl, 2'),0x371fb49:('je','0x371fcdc'),
0x371fb52:('sub','rsi, qword ptr [rcx]'),0x371fb55:('jb','0x371fcee'),
0x371fb93:('mov','byte ptr [rsp + 0x78], dl'),0x371fbb0:('mov','edx, 1'),
0x371fbb8:('call','0x3ebfdb0'),0x371fbd0:('mov','r13, qword ptr [rsp + 0x38]'),
0x371fbdb:('sub','rdx, 3'),0x371fbe4:('cmovae','rcx, rdx'),
0x371fc22:('call','rax'),0x371fc55:('mov','qword ptr [rbx], rbp'),
0x371fc58:('mov','qword ptr [rbx + 8], r15'),0x371fc5c:('mov','qword ptr [rbx + 0x10], r14'),
0x371fc60:('mov','qword ptr [rbx + 0x18], r13'),0x371fc64:('movzx','ebp, byte ptr [rbx + 0xa0]'),
0x371fc75:('cmp','bpl, 1'),0x371fc7b:('lock inc','qword ptr [rdi]'),
0x371fc7f:('jle','0x371fda6'),0x371fc91:('mov','eax, 3'),
0x371fc96:('xchg','qword ptr [rbx + 0x90], rax'),0x371fc9d:('cmp','rax, 2'),
0x371fca3:('add','rdi, 0x1d8'),0x371fcaa:('call','0x5bc0de0'),
0x371fcb9:('lock dec','qword ptr [rax]'),0x371fcbd:('jne','0x371fcca'),
0x371fd00:('mov','rsi, qword ptr [r12 + 8]'),0x371fd08:('je','0x371fd2c'),
0x371fd2c:('mov','qword ptr [rbx], rbp'),0x371fd2f:('mov','qword ptr [rbx + 8], r15'),
0x371fd38:('mov','qword ptr [rbx + 0x10], rax'),0x371fd3c:('mov','qword ptr [rbx + 0x18], r13'),
0x371fd40:('jmp','0x371fd9b'),0x371fd45:('je','0x371fd9b'),
0x371fd4c:('lock dec','qword ptr [rax]'),0x371fd50:('jne','0x371fd9b'),
0x371fd5d:('jmp','0x371fd9b'),0x371fd65:('mov','rdi, rax'),
0x371fd75:('lock dec','qword ptr [rcx]'),
0x371fd79:('dec','qword ptr fs:[0xfffffffffffffba0]'),
0x371fd82:('mov','r15, rax'),0x371fd85:('mov','r14, rdx'),
0x371fd88:('mov','byte ptr fs:[0xfffffffffffffba8], 0'),
0x371fd91:('mov','ebp, 5'),0x371fd96:('jmp','0x371fbd5'),
0x371fda6:('ud2',''),0x5bbf668:('mov','esi, 0x57'),
}
MUTATE=[0x371fb3f,0x371fb46,0x371fb55,0x371fbb0,0x371fc7f,0x371fc91,0x371fc9d,0x371fd40,0x371fd79,0x371fd88,0x371fd91,0x371fd96]
def require(ok,msg):
 if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(b,a):
 c=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);c.detail=True;return list(c.disasm(b,a))
def facts(ins,expected):
 d={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,w in expected.items():require(d.get(a)==w,f'fact {a:#x}: {d.get(a)} != {w}')
def collect():
 image=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(image)==SHA,'target digest')
 e=ELFFile(io.BytesIO(image));ss=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS']
 def read(a,n):
  for s in ss:
   if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
    o=s['sh_offset']+a-s['sh_addr'];return image[o:o+n]
  raise ValueError('unmapped address')
 prior=json.loads((HERE/'prior-snapshot.json').read_text(encoding="utf-8"));require(prior['target_sha256']==SHA,'prior target')
 for old in prior['functions']:
  a,z=int(old['start'],16),int(old['end'],16);require(sha(read(a,z-a))==old['sha256'],'prior body drift')
 fs={f['initial_location']:f for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
 rs={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
 def rel(a):
  r=rs[a];require(r['r_info_type']==8,'relative relocation');return r['r_addend']
 bodies=[];edges=[];allins=[];selected=[];controls=[]
 for a,z in BOUNDS.items():
  require(fs[a]['address_range']==z-a,'FDE extent');b=read(a,z-a);ins=decode(b,a);allins+=ins
  require(sum(i.size for i in ins)==len(b),'complete decode');ips={i.address for i in ins}
  bodies.append({'start':hex(a),'end':hex(z),'sha256':sha(b),'instructions':len(ins)})
  for i in ins:
   if i.address in FACTS:selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip())
   if i.mnemonic=='call' or i.group(capstone.CS_GRP_JUMP):
    row={'site':hex(i.address),'op':i.mnemonic,'operand':i.op_str};o=i.operands[0]
    if o.type==X86_OP_IMM:
     row['target']=hex(o.imm)
     if a<=o.imm<z:require(o.imm in ips,'CFG boundary')
    elif o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP:
     slot=i.address+i.size+o.mem.disp;row.update(slot=hex(slot),target=hex(rel(slot)))
    edges.append(row)
  for site in MUTATE:
   if a<=site<z:
    i=next(i for i in ins if i.address==site);bad=bytearray(b);bad[site-a+i.size-1]^=1
    try:facts(decode(bytes(bad),a),{site:FACTS[site]})
    except ValueError:controls.append(hex(site))
    else:raise ValueError('instruction control escaped')
 facts(allins,FACTS)
 def rip(site,want):
  i=next(i for i in allins if i.address==site)
  ops=[o for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
  require(len(ops)==1 and i.address+i.size+ops[0].mem.disp==want,'RIP edge')
 slots={hex(a):hex(rel(a)) for a in [0x64e6fb8,0x64dfe88,0x64dfe90,0x64e0be0,0x64df4c0,0x64df4b8,0x64e02e8]}
 for site,slot in [(0x371fd68,0x64dfe88),(0x371fd6e,0x64dfe90),(0x371fda0,0x64e6fb8),(0x371fd57,0x64e0be0),(0x371fcc4,0x64e0be0),(0x5bbf66d,0x64df4b8),(0x5bbf673,0x64e02e8)]:rip(site,slot)
 require(rel(0x64e6fb8)==0x5bbf660 and rel(0x64dfe88)==0x5bb19f0 and rel(0x64dfe90)==0x6500090,'catch/abort ownership')
 # No assignment to R13 along catch landing: word 3 is not established.
 require(not any('r13' in i.op_str for i in allins if 0x371fd65<=i.address<=0x371fd96),'unknown caught word')
 pos=fs[0x371fb10].lsda_pointer;start=pos
 def byte():
  nonlocal pos
  x=read(pos,1)[0];pos+=1;return x
 def uleb():
  v=k=0
  while True:
   c=byte();v|=(c&127)<<k
   if c<128:return v
   k+=7;require(k<64,'ULEB bound')
 require(byte()==255,'LSDA LPStart');require(byte()==155,'LSDA type encoding');uleb()
 require(byte()==1,'callsite encoding');length=uleb();end=pos+length;table=[]
 while pos<end:
  off,size,landing,action=uleb(),uleb(),uleb(),uleb()
  table.append({'start':hex(0x371fb10+off),'end':hex(0x371fb10+off+size),'landing':hex(0x371fb10+landing) if landing else None,'action':action})
 require(pos==end,'LSDA boundary')
 associations={0x371fbb8:0x371fd65,0x371fce3:0x371fd9b,0x371fcf5:0x371fd65,
  0x371fc22:0x371fd00,0x371fcaa:0x371fd42,0x371fcc4:0x371fd9b,0x371fd57:0x371fd5f,0x371fda0:0x371fda8}
 for call,landing in associations.items():
  matches=[r for r in table if int(r['start'],16)<=call<int(r['end'],16)]
  require(len(matches)==1 and matches[0]['landing']==hex(landing),'exception association')
 # Abort diagnostic and source Location bind dependency ownership, not original names.
 rip(0x5bbf661,0x9401c8);message=read(0x9401c8,87).split(b'\0',1)[0].decode()
 require('Rayon' in message or 'rayon' in message,'abort diagnostic')
 loc=read(0x646a318,24);path=read(rel(0x646a318),int.from_bytes(loc[8:16],'little')).decode()
 record={'target_sha256':SHA,'bodies':bodies,'edges':edges,'slots':slots,
  'lsda':{'va':hex(start),'raw':read(start,end-start).hex(),'callsites':table},
  'associations':{hex(k):hex(v) for k,v in associations.items()},
  'abort_diagnostic_prefix':message,'abort_argument_esi':87,'abort_data_87_bytes':read(0x9401c8,87).hex(),'missing_capture_location':{'path':path,'line':int.from_bytes(loc[16:20],'little'),'column':int.from_bytes(loc[20:24],'little')},
  'facts':len(FACTS),'byte_controls':controls,'normalization_masks':[],'target_execution':False}
 return record,'va\tbytes\tmnemonic\toperands\n'+'\n'.join(selected)+'\n',read(0x371fb10,670)
def build(target):
 source=HERE/'callback.rs';version=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip()
 require(version.startswith('rustc 1.95.0 '),'pinned compiler')
 with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='fees27-callback-') as td:
  p=Path(td);objs=[]
  flags=['--edition=2021','-Copt-level=3','-Cpanic=unwind','-Ccodegen-units=1','-Ctarget-cpu=x86-64','--remap-path-prefix',str(ROOT)+'=/repo']
  for n in ['a','b']:
   out=p/(n+'.o');subprocess.run(['rustc','+1.95.0',str(source),'--crate-name=fees_callback','--crate-type=lib','--emit=obj',*flags,'-o',str(out)],check=True);objs.append(out.read_bytes())
  require(objs[0]==objs[1],'two build identity')
  e=ELFFile(io.BytesIO(objs[0]));syms=e.get_section_by_name('.symtab').get_symbol_by_name('callback_transition');require(len(syms)==1,'candidate symbol')
  s=syms[0];body=e.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
  result={'compiler':version,'flags':flags[:-2]+['--remap-path-prefix','REPOSITORY=/repo'],
   'source_sha256':sha(source.read_bytes()),'object_sha256':sha(objs[0]),'candidate_sha256':sha(body),
   'candidate_bytes':len(body),'target_bytes':len(target),'two_builds_identical':True,
   'comparison':'extent-mismatch' if len(body)!=len(target) else 'unmatched-effect-model',
   'raw_equal':body==target,'normalization_masks':[],'native_abi_compatible':False}
  test=p/'tests';subprocess.run(['rustc','+1.95.0',str(source),'--test',*flags,'-o',str(test)],check=True)
  subprocess.run([str(test),'--test-threads=1'],check=True)
  replacements=[('if i.capture == 2','if i.capture == 3'),('o.global.wrapping_sub(1)','o.global.wrapping_sub(2)'),
   ('span, queued: 1','span, queued: 0'),('i.latch == 2','i.latch == 3'),
   ('Some(i.caught[1]), None','Some(i.caught[1]), Some(0)'),('(i.refs as i64) < 0','(o.refs as i64) < 0')]
  for n,(a,b) in enumerate(replacements):
   text=source.read_text(encoding="utf-8");require(a in text,'model mutation anchor');mut=p/f'mut{n}.rs';mut.write_text(text.replace(a,b,1), encoding="utf-8");exe=p/f'mut{n}'
   subprocess.run(['rustc','+1.95.0',str(mut),'--test',*flags,'-o',str(exe)],check=True,stdout=subprocess.DEVNULL)
   run=subprocess.run([str(exe),'--test-threads=1'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
   require(run.returncode!=0,'model mutation escaped')
  result['rejected_model_mutations']=len(replacements)
 return result
if __name__=='__main__':
 record,selected,target=collect();comparison=build(target)
 if sys.argv[1:]==['--record']:
  (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(HERE/'selected.tsv').write_text(selected, encoding="utf-8")
  (HERE/'comparison.json').write_text(json.dumps(comparison,indent=2)+'\n', encoding="utf-8")
 else:
  require(not sys.argv[1:],'no arguments required')
  require(record==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'observations drift')
  require(selected==(HERE/'selected.tsv').read_text(encoding="utf-8"),'selected bytes drift')
  require(comparison==json.loads((HERE/'comparison.json').read_text(encoding="utf-8")),'comparison drift')
  for mutate in [lambda x:x['bodies'][0].update(end='0x371fdad'),lambda x:x['associations'].update({'0x371fce3':'0x371fd65'}),lambda x:x['edges'].pop()]:
   bad=copy.deepcopy(record);mutate(bad);require(bad!=record,'record corruption escaped')
 print(json.dumps({'facts':record['facts'],'byte_mutations_rejected':len(record['byte_controls']),'LSDA_associations':len(record['associations']),'comparison':comparison},indent=2))
