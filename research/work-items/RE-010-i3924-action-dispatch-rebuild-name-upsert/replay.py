#!/usr/bin/env python3
"""Static #115 observations and offline authored-Rust tests. No captured execution."""
import hashlib, importlib.util, io, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
WORK=ROOT/'work/round8-18/name-upsert'
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2dbff30,0x2dc06d2
SOURCE=HERE/'candidate.rs'
IMPLEMENTATION=ROOT/'src/node115-display-name-state/upsert.rs'
FACTS={
 0x2dbff53:('mov','rbx, qword ptr [rsi]'),
 0x2dbff56:('mov','rax, qword ptr [rsi + 0x18]'),
 0x2dbff5d:('neg','rcx'),
 0x2dbff60:('seto','cl'),
 0x2dbff63:('cmp','rax, 0x20'),
 0x2dbff67:('setb','dl'),
 0x2dbff6a:('and','dl, cl'),
 0x2dbff84:('mov','qword ptr [r12 + 8], 0'),
 0x2dbff8d:('mov','qword ptr [r12 + 0x18], 0'),
 0x2dc0003:('call','0x2381be0'),
 0x2dc00f7:('mov','qword ptr [r12 + 0x10], 0'),
 0x2dc0120:('call','0x24c9000'),
 0x2dc0128:('setne','cl'),
 0x2dc0130:('cmp','rsi, 0x40'),
 0x2dc0134:('setae','dil'),
 0x2dc0138:('test','cl, dil'),
 0x2dc0156:('mov','qword ptr [r12], 0'),
 0x2dc017a:('call','0x23ae9a0'),
 0x2dc01ea:('test','al, 1'),
 0x2dc023c:('call','0x24bda40'),
 0x2dc0335:('add','rdx, qword ptr [r12 + 0x10]'),
 0x2dc033f:('cmovae','rax, rcx'),
 0x2dc0343:('sub','rdx, rax'),
 0x2dc034b:('lea','rcx, [rdx + rdx*2]'),
 0x2dc034f:('shl','rcx, 4'),
 0x2dc0357:('add','rbp, 0x18'),
 0x2dc0433:('movzx','eax, word ptr [rbp + 0x1ee]'),
 0x2dc045d:('mov','ebx, 0x110'),
 0x2dc0480:('mov','edx, 0x14'),
 0x2dc04a1:('add','rbx, 0x14'),
 0x2dc04d6:('jb','0x2dc0611'),
 0x2dc04e1:('mov','rbp, qword ptr [rbp + r13*8 + 0x1f0]'),
 0x2dc050a:('mov','qword ptr [rax + 0x10], rcx'),
 0x2dc0512:('movups','xmmword ptr [rax], xmm0'),
 0x2dc0515:('mov','qword ptr [rbp], rbx'),
 0x2dc0519:('mov','qword ptr [rbp + 8], r13'),
 0x2dc051d:('mov','qword ptr [rbp + 0x10], rdx'),
 0x2dc0589:('call','0x26df210'),
 0x2dc05b5:('mov','qword ptr [rax], r14'),
 0x2dc06c2:('xor','edx, edx'),
 0x2dc06cd:('call','0x63f0a50'),
}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):
 try:return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
 except subprocess.CalledProcessError as error:
  print(error.output,file=sys.stderr);raise
def require(x,label):
 if not x:raise AssertionError(label)
def fact(dec,read,a,expected):
 rows=list(dec.disasm(read(a,15),a,count=1))
 require(rows and (rows[0].mnemonic,rows[0].op_str)==expected,f'fact {a:#x}: {[(i.mnemonic,i.op_str) for i in rows]} != {expected}')
def main():
 record='--record' in sys.argv
 WORK.mkdir(parents=True,exist_ok=True)
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 require(sha(data)==PIN,'target digest')
 spec=importlib.util.spec_from_file_location('elf_support',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
 support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
 image=support.Image(data)
 _,fdes=support.eh_frame_records(data,image.sections)
 by_start={f['start']:f for f in fdes}
 require(by_start[START]['end']==END,'full FDE')
 dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);dec.detail=True
 body=image.get(START,END-START)
 rows=list(dec.disasm(body,START)); starts={i.address for i in rows}
 require(sum(i.size for i in rows)==len(body),'complete decode')
 for i in rows:
  if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
   require(i.operands[0].imm in starts,'internal jump destination')
 for a,expected in FACTS.items():
  require(a in starts,'fact instruction boundary');fact(dec,image.get,a,expected)
  i=next(x for x in rows if x.address==a)
  modified=bytearray(image.get(a,15));modified[i.size-1]^=1
  try:fact(dec,lambda va,n:bytes(modified[:n]),a,expected)
  except AssertionError:pass
  else:raise AssertionError(f'corruption accepted {a:#x}')
 caller=next(dec.disasm(image.get(0x2c76685,5),0x2c76685))
 require(caller.mnemonic=='call' and caller.operands[0].imm==START,'core incoming edge')
 require(by_start[0x2c76380]['end']==0x2c766dc,'caller FDE')
 target_elf=ELFFile(io.BytesIO(data))
 reloc=image.relocs(); dynsym=target_elf.get_section_by_name('.dynsym')
 bindings={}
 for slot in [0x64df4a0,0x64dfb50,0x64df770]:
  info,addend,_=reloc[slot]
  bindings[hex(slot)]={'type':info&0xffffffff,'addend':hex(addend),'symbol':dynsym.get_symbol(info>>32).name if info>>32 else None}
 require(bindings['0x64dfb50']['symbol']=='memcmp','key comparison import')
 require(reloc[0x64df4a0][0]==8 and reloc[0x64df4a0][1]==0x635de30,'release binding')
 calls=[]
 for i in rows:
  if i.mnemonic!='call':continue
  row={'site':hex(i.address),'bytes':i.bytes.hex(),'operands':i.op_str}
  if i.operands[0].type==X86_OP_IMM:
   dest=i.operands[0].imm;row['target']=hex(dest)
   if dest in by_start:
    end=by_start[dest]['end'];row.update(end=hex(end),sha256=sha(image.get(dest,end-dest)))
   else:require(dest==0x63f0a50,'unknown non-FDE callee')
  elif i.operands[0].type==X86_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
   row['slot']=hex(i.address+i.size+i.operands[0].mem.disp)
  else:
   # Selected register loads are visible in this complete body.
   row['slot']=hex(0x64dfb50 if i.op_str=='r14' else 0x64df4a0)
  calls.append(row)
 remap=['--remap-path-prefix',str(ROOT)+'=/node115-reconstruction']
 flags=['--edition=2024','--crate-type=lib','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1']
 for tag in ['a','b']:
  run(['rustc','+1.95.0','--crate-name','node115_display_name_state',*flags,*remap,'--emit=obj',str(SOURCE),'-o',str(WORK/f'{tag}.o')])
 require((WORK/'a.o').read_bytes()==(WORK/'b.o').read_bytes(),'repeat objects')
 elf=ELFFile(io.BytesIO((WORK/'a.o').read_bytes()));symtab=elf.get_section_by_name('.symtab')
 symbols=[s for s in symtab.iter_symbols() if s['st_info']['type']=='STT_FUNC' and 'NameRows6upsert' in s.name]
 require(len(symbols)==1,'one complete implementation function')
 sym=symbols[0];section=elf.get_section(sym['st_shndx']);candidate=section.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rels=[]
 for sec in elf.iter_sections():
  if sec['sh_type']=='SHT_RELA' and sec['sh_info']==sym['st_shndx']:
   table=elf.get_section(sec['sh_link'])
   for r in sec.iter_relocations():
    if sym['st_value']<=r['r_offset']<sym['st_value']+sym['st_size']:
     rels.append({'offset':r['r_offset']-sym['st_value'],'type':r['r_info_type'],'symbol':table.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
 run(['rustc','+1.95.0','--crate-name','node115_display_name_state',*flags,*remap,'--emit=link',str(SOURCE),'-o',str(WORK/'libnode115_display_name_state.rlib')])
 run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3',str(HERE/'check.rs'),'--extern',f'node115_display_name_state={WORK}/libnode115_display_name_state.rlib','-o',str(WORK/'check')])
 tests=run([str(WORK/'check')]).strip()
 result={'target_sha256':PIN,'target_fde':[hex(START),hex(END)],'target_body_sha256':sha(body),'original_bytes':len(body),'source_bytes':len(candidate),'source_body_sha256':sha(candidate),'mode':'extent-mismatch' if len(body)!=len(candidate) else 'unmatched','normalization_masks':[], 'two_objects_equal':True,'fact_controls':len(FACTS),'calls':calls,'target_bindings':bindings,'source_relocations':rels,'rustc':run(['rustc','+1.95.0','--version']).strip(),'capstone':capstone.__version__,'flags':flags,'remap_path_prefix':'REPOSITORY=/node115-reconstruction','source_sha256':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [SOURCE,IMPLEMENTATION]},'opaque_data':{hex(a):sha(image.get(a,n)) for a,n in [(0x5ee15f,20),(0x642faf0,24)]},'tests':tests}
 outputs={'comparison.json':json.dumps(result,indent=2)+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{(i.mnemonic+" "+i.op_str).rstrip()}\n' for i in rows),'candidate.hex':candidate.hex()+'\n'}
 for name,text in outputs.items():
  if record:(HERE/name).write_text(text, encoding="utf-8")
  else:require((HERE/name).read_text(encoding="utf-8")==text,f'retained {name}')
 print(tests)
 print(f'PASS: target FDE {len(body)} bytes; independent Rust {len(candidate)} bytes; 2 equal fresh objects; {len(FACTS)} fact corruptions rejected; {len(calls)} target call sites; {len(rels)} source relocations; no identity claim')
if __name__=='__main__':main()
