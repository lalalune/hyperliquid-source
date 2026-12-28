#!/usr/bin/env python3
"""Static target verification and execution of independently authored Rust only."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x24432e0,0x244368a
WORK=ROOT/'work/worker18/dying-cursor'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def sha(b):return hashlib.sha256(b).hexdigest()
def run(a):return subprocess.check_output(a,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(e,va,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
 raise AssertionError(hex(va))
# Manually selected semantic obligations, independent of retained raw digest.
FACT_TEXT='''24432ee|mov|rax, qword ptr [rsi + 0x40]
24432f5|je|0x2443389
24432fe|mov|qword ptr [rsi + 0x40], rax
2443302|cmp|dword ptr [rsi], 1
2443305|jne|0x244367b
2443320|movzx|ecx, word ptr [rdi + 0x1ee]
244332a|jae|0x24434c4
2443343|add|rcx, 0x1f8
244334d|and|rdx, 7
2443363|lea|rcx, [rax + 0x1f0]
2443398|mov|qword ptr [rsi], 0
244339f|cmp|rdx, 1
24433a3|jne|0x244340e
24433b4|mov|rax, qword ptr [r14]
24433bc|mov|r12d, 0x1f0
24433d6|lea|r15, [r15 + 1]
24433da|mov|esi, 0x250
24433df|cmove|rsi, r12
24433e3|xor|edx, edx
244340e|mov|qword ptr [r13], 0
2443440|mov|rdi, qword ptr [rdi + 0x1f0]
244349e|mov|qword ptr [rsi], 1
24434a5|mov|qword ptr [rsi + 8], rdi
24434ac|movups|xmmword ptr [rax], xmm0
24434e0|mov|r15, qword ptr [rdi]
24434e6|je|0x2443653
24434ec|lea|r12, [rax + 1]
24434f0|movzx|r14d, word ptr [rdi + 0x1ec]
24434fb|mov|esi, 0x250
2443500|cmove|rsi, rbp
244350e|cmp|r14w, word ptr [r15 + 0x1ee]
2443516|jae|0x24434e0
2443528|lea|rdx, [r14 + 1]
2443581|mov|qword ptr [r13], r15
2443585|mov|qword ptr [r13 + 8], r12
2443589|mov|qword ptr [r13 + 0x10], r14
244358d|mov|qword ptr [rsi + 8], rax
2443591|mov|qword ptr [rsi + 0x10], 0
2443599|mov|qword ptr [rsi + 0x18], rdx
2443660|cmove|rsi, rax
2443679|ud2|
2443688|ud2|'''
FACTS={int(a,16):(m,o) for a,m,o in (x.split('|') for x in FACT_TEXT.splitlines())}
def check(b):
 ins=list(md.disasm(b,START));assert sum(i.size for i in ins)==len(b)
 obs={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,v in FACTS.items():assert obs.get(a)==v,(hex(a),obs.get(a),v)
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in obs
 return ins

def main():
 assert sys.argv[1:] in ([],['--record'])
 WORK.mkdir(parents=True,exist_ok=True)
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
 e=ELFFile(io.BytesIO(data));raw=get(e,START,END-START);ins=check(raw)
 _,fs=eh_frame_records(data,sections(data));fdes={f['start']:f for f in fs};assert fdes[START]['end']==END
 for a in FACTS:
  i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
  try:check(bad)
  except AssertionError:pass
  else:raise AssertionError('accepted corruption')
 # Selected owning caller; complete caller extent is independently FDE-checked.
 assert fdes[0x2dbff30]['end']==0x2dc06d2
 caller=list(md.disasm(get(e,0x2dbff30,0x7a2),0x2dbff30))
 xrefs=[hex(i.address) for i in caller if i.mnemonic=='call' and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==START]
 assert xrefs
 rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
 bindings=[]
 for slot in [0x64df4a0,0x64df830]:
  r=rel[slot];assert r['r_info_type']==8
  target=r['r_addend'];f=fdes[target]
  bindings.append({'slot':hex(slot),'target':hex(target),'end':hex(f['end']),'sha256':sha(get(e,target,f['end']-target))})
 calls=[]
 for i in ins:
  if i.mnemonic=='call':
   op=i.operands[0]
   if op.type==capstone.x86.X86_OP_REG:assert i.op_str=='rbx';slot=0x64df4a0
   else:assert op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP;slot=i.address+i.size+op.mem.disp
   assert slot in (0x64df4a0,0x64df830)
   calls.append({'site':hex(i.address),'slot':hex(slot)})
 # Both assignments feeding call rbx resolve the release GOT slot.
 for a in [0x24433c2,0x24434d0]:
  i=next(i for i in ins if i.address==a);assert i.mnemonic=='mov' and i.operands[0].reg==capstone.x86.X86_REG_RBX
  assert i.address+i.size+i.operands[1].mem.disp==0x64df4a0
 commands=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1','--remap-path-prefix',str(ROOT)+'=.',str(HERE/'probe.rs')]
 for n in ['a','b']:run(commands+['-o',str(WORK/f'{n}.o')])
 objdata=(WORK/'a.o').read_bytes();assert objdata==(WORK/'b.o').read_bytes()
 o=ELFFile(io.BytesIO(objdata));sym=next(s for s in o.get_section_by_name('.symtab').iter_symbols() if s.name=='dying_next')
 sec=o.get_section(sym['st_shndx']);candidate=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rs=o.get_section_by_name('.rela'+sec.name);syms=o.get_section(rs['sh_link'])
 relocations=[{'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name} for r in rs.iter_relocations()]
 assert {r['symbol'] for r in relocations}=={'release_node','cursor_failure'}
 logs=[]
 for opt in ['0','3']:
  run(['rustc','--edition=2024','--crate-type=rlib','--crate-name=probe','-C','opt-level='+opt,str(HERE/'probe.rs'),'-o',str(WORK/'libprobe.rlib')])
  run(['rustc','--edition=2024','-C','opt-level='+opt,str(HERE/'check.rs'),'--extern',f'probe={WORK}/libprobe.rlib','-o',str(WORK/'check')])
  logs.append(run([str(WORK/'check')]).strip())
  for arg,code in [('bad-tag',71),('missing-parent',72)]:
   p=subprocess.run([str(WORK/'check'),arg],capture_output=True);assert p.returncode==code
 result={'target_sha256':PIN,'target_fde':[hex(START),hex(END)],'target_body_sha256':sha(raw),'target_bytes':len(raw),'candidate_bytes':len(candidate),'candidate_sha256':sha(candidate),'comparison':'extent-mismatch' if len(raw)!=len(candidate) else 'unmatched','raw_equal':candidate==raw,'normalization_masks':[],'repeat_objects_equal':True,'facts_and_corruptions':len(FACTS),'selected_upsert_xrefs':xrefs,'target_calls':calls,'target_bindings':bindings,'candidate_relocations':relocations,'opaque_panic_data':[{'va':hex(a),'sha256_24':sha(get(e,a,24))} for a in [0x642fba8,0x642fc20]],'tests_debug_release':logs,'failure_exit_codes':[71,72],'tools':{'rustc':run(['rustc','--version']).strip(),'binutils':run(['objdump','--version']).splitlines()[0],'capstone':capstone.__version__}}
 outputs={'comparison.json':json.dumps(result,indent=2)+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins),'candidate.hex':candidate.hex()+'\n','compiler.txt':run(['objdump','-dr','-Mintel','--section='+sec.name,str(WORK/'a.o')]).replace(str(WORK),'work/worker18/dying-cursor')}
 outputs['compiler.txt']='\n'.join(x.rstrip() for x in outputs['compiler.txt'].splitlines())+'\n'
 for n,s in outputs.items():
  if '--record' in sys.argv:(HERE/n).write_text(s, encoding="utf-8")
  else:assert (HERE/n).read_text(encoding="utf-8")==s,('record drift',n)
 print(logs[0]);print(f'PASS {len(FACTS)} static facts/corruptions; debug/release and 2 failure controls each; target {len(raw)} / candidate {len(candidate)} bytes; {len(relocations)} compiler relocations')
if __name__=='__main__':main()
