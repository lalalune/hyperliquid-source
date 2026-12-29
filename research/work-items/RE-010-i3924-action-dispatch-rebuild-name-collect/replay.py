#!/usr/bin/env python3
"""Authenticate static #115 bytes; compile and run only independently authored Rust."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x2381be0,0x2381eed
WORK=ROOT/'work/w18-name-collect'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
# Manually selected semantic requirements; mutation controls bypass raw hashes.
FACT_TEXT='''2381bf3|mov|r15, qword ptr [rsi + 0x40]
2381bfa|shl|rax, 4
2381bfe|lea|rsi, [rax + rax*2]
2381c02|movabs|rax, 0x2aaaaaaaaaaaaaa
2381c0c|cmp|r15, rax
2381c0f|jbe|0x2381c1b
2381c11|xor|edi, edi
2381c1e|test|rsi, rsi
2381c21|je|0x2381c3e
2381c26|mov|rdi, rsi
2381c2f|test|rax, rax
2381c34|mov|edi, 8
2381c3e|mov|eax, 8
2381c43|xor|r15d, r15d
2381c46|mov|qword ptr [rsp], r15
2381c4f|mov|qword ptr [rsp + 0x10], 0
2381c58|mov|rdx, qword ptr [r14 + 0x40]
2381c97|cmp|rdx, r15
2381c9a|ja|0x2381e0d
2381ca0|xor|r12d, r12d
2381cf6|call|0x24432e0
2381d03|je|0x2381d80
2381d05|mov|rcx, qword ptr [rsp + 0x28]
2381d0a|lea|rdx, [rcx + rcx*4]
2381d0e|movups|xmm0, xmmword ptr [rax + rdx*4 + 0x110]
2381d1e|mov|edx, dword ptr [rax + rdx*4 + 0x120]
2381d2c|lea|rdx, [rcx + rcx*2]
2381d30|mov|rcx, qword ptr [rax + rdx*8 + 8]
2381d35|movups|xmm0, xmmword ptr [rax + rdx*8 + 0x10]
2381d45|neg|rax
2381d48|jo|0x2381d80
2381d63|mov|qword ptr [r13 - 8], rcx
2381d6f|movups|xmmword ptr [r13], xmm0
2381d74|inc|r12
2381d77|add|r13, 0x30
2381d8f|call|0x24432e0
2381dbe|test|rsi, rsi
2381dc1|je|0x2381dd4
2381dcb|mov|rdi, qword ptr [rax + 8]
2381dcf|xor|edx, edx
2381dda|call|0x24432e0
2381dee|mov|qword ptr [rbx + 0x10], rax
2381df6|movups|xmmword ptr [rbx], xmm0
2381e10|mov|ecx, 8
2381e15|mov|r8d, 0x30
2381e1b|xor|esi, esi
2381e1d|call|0x231e050
2381e3c|call|0x2480dc0
2381e58|call|0x2480dc0
2381e6b|call|0x23135b0
2381e73|call|0x63f0a50
2381eae|test|rsi, rsi
2381ebf|xor|edx, edx
2381eca|call|0x24432e0
2381edc|call|0x63f0a50'''
FACTS={int(a,16):(m,o) for a,m,o in (x.split('|') for x in FACT_TEXT.splitlines())}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(a):return subprocess.check_output(a,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(e,va,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
 raise AssertionError(hex(va))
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
 _,fs=eh_frame_records(data,sections(data));fdes={f['start']:f for f in fs}
 assert fdes[START]['end']==END
 for a in FACTS:
  i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
  try:check(bad)
  except AssertionError:pass
  else:raise AssertionError(('accepted corruption',hex(a)))
 # Confirm one actual owning caller rather than assigning generic alloc code by proximity.
 assert fdes[0x2dbff30]['end']==0x2dc06d2
 caller=list(md.disasm(get(e,0x2dbff30,0x7a2),0x2dbff30))
 xrefs=[hex(i.address) for i in caller if i.mnemonic=='call' and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm==START]
 assert len(xrefs)==1
 rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
 bindings=[]
 for slot in [0x64df480,0x64df498,0x64df4a0,0x64df4c0]:
  r=rel[slot];assert r['r_info_type']==8
  target=r['r_addend'];f=fdes[target]
  bindings.append({'slot':hex(slot),'target':hex(target),'end':hex(f['end']),'sha256':sha(get(e,target,f['end']-target))})
 calls=[];direct=set()
 for i in ins:
  if i.mnemonic!='call':continue
  op=i.operands[0];c={'site':hex(i.address)}
  if op.type==capstone.x86.X86_OP_IMM:c['target']=hex(op.imm);direct.add(op.imm)
  elif op.type==capstone.x86.X86_OP_REG:assert i.op_str=='r12';c['slot']='0x64df4a0'
  else:
   assert op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP
   slot=i.address+i.size+op.mem.disp;assert slot in rel;c['slot']=hex(slot)
  calls.append(c)
 for a in [0x2381da8,0x2381e97]:
  i=next(i for i in ins if i.address==a)
  assert i.mnemonic=='mov' and i.operands[0].reg==capstone.x86.X86_REG_R12
  assert i.address+i.size+i.operands[1].mem.disp==0x64df4a0
 assert direct=={0x24432e0,0x231e050,0x2480dc0,0x23135b0,0x63f0a50}
 helpers=[{'start':hex(a),'end':hex(fdes[a]['end']),'sha256':sha(get(e,a,fdes[a]['end']-a))} for a in sorted(direct) if a in fdes]
 # Resolve the unwind PLT via its real JUMP_SLOT symbol, independently of objdump labels.
 stub=list(md.disasm(get(e,0x63f0a50,6),0x63f0a50))[0]
 assert stub.mnemonic=='jmp'
 slot=stub.address+stub.size+stub.operands[0].mem.disp
 plt=e.get_section_by_name('.rela.plt');pr=next(r for r in plt.iter_relocations() if r['r_offset']==slot)
 assert e.get_section(plt['sh_link']).get_symbol(pr['r_info_sym']).name=='_Unwind_Resume'
 commands=['rustc','+1.95.0','--edition=2024','--crate-name=probe','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','codegen-units=1','--remap-path-prefix',str(ROOT)+'=.',str(HERE/'probe.rs')]
 for n in ['a','b']:run(commands+['-o',str(WORK/f'{n}.o')])
 objdata=(WORK/'a.o').read_bytes();assert objdata==(WORK/'b.o').read_bytes()
 o=ELFFile(io.BytesIO(objdata));syms=o.get_section_by_name('.symtab')
 sym=next(s for s in syms.iter_symbols() if s.name=='collect_names')
 sec=o.get_section(sym['st_shndx']);candidate=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 assert len(candidate)==len(sec.data())
 rs=o.get_section_by_name('.rela'+sec.name);rsyms=o.get_section(rs['sh_link'])
 relocations=[]
 for r in rs.iter_relocations():
  s=rsyms.get_symbol(r['r_info_sym']);row={'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':s.name}
  if isinstance(s['st_shndx'],int):
   ssec=o.get_section(s['st_shndx']);row['local_section']=ssec.name;row['local_section_sha256']=sha(ssec.data());row['local_section_bytes']=len(ssec.data())
  relocations.append(row)
 logs=[]
 def build_test(source,opt):
  run(['rustc','+1.95.0','--edition=2024','--crate-type=rlib','--crate-name=probe','-C','opt-level='+opt,str(source),'-o',str(WORK/'libprobe.rlib')])
  run(['rustc','+1.95.0','--edition=2024','-C','opt-level='+opt,str(HERE/'check.rs'),'--extern',f'probe={WORK}/libprobe.rlib','-o',str(WORK/'check')])
 for opt in ['0','3']:
  build_test(HERE/'probe.rs',opt);logs.append(run([str(WORK/'check')]).strip())
 # Compile altered authored source; the same tests must reject each semantic change.
 mutations=['input.rev().collect()', 'input.skip(1).collect()',
            'input.map(|(k,v)| (k,v.clone())).collect()',
            '{ let mut v: Vec<_> = input.collect(); v.reserve_exact(1); v }']
 for index,replacement in enumerate(mutations):
  text=(HERE/'probe.rs').read_text(encoding="utf-8");assert text.count('input.collect()')==1
  mutant=WORK/'mutant.rs';mutant.write_text(text.replace('input.collect()',replacement), encoding="utf-8")
  build_test(mutant,'3')
  result=subprocess.run([str(WORK/'check')],capture_output=True)
  assert result.returncode!=0,('accepted Rust mutant',index)
  assert b'panicked' in result.stderr
 result={'target_sha256':PIN,'target_fde':[hex(START),hex(END)],'target_body_sha256':sha(raw),'target_bytes':len(raw),'candidate_bytes':len(candidate),'candidate_sha256':sha(candidate),'comparison':'extent-mismatch' if len(raw)!=len(candidate) else 'unmatched','raw_equal':candidate==raw,'normalization_masks':[],'repeat_objects_equal':True,'candidate_object_sha256':sha(objdata),'facts_and_corruptions':len(FACTS),'selected_upsert_xrefs':xrefs,'target_calls':calls,'target_bindings':bindings,'direct_helper_fdes':helpers,'unwind_plt':{'address':'0x63f0a50','slot':hex(slot),'symbol':'_Unwind_Resume'},'candidate_relocations':relocations,'tests_debug_release':logs,'rust_mutations_rejected':len(mutations),'tools':{'rustc':run(['rustc','+1.95.0','--version']).strip(),'binutils':run(['objdump','--version']).splitlines()[0],'capstone':capstone.__version__},'parser_inputs':{p:sha((ROOT/p).read_bytes()) for p in ['tools/elf_index.py','tools/fde_extents.py']}}
 outputs={'comparison.json':json.dumps(result,indent=2)+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins),'candidate.hex':candidate.hex()+'\n','compiler.txt':run(['objdump','-dr','-Mintel','--section='+sec.name,str(WORK/'a.o')]).replace(str(WORK),'work/w18-name-collect')}
 outputs['compiler.txt']='\n'.join(x.rstrip() for x in outputs['compiler.txt'].splitlines())+'\n'
 for n,s in outputs.items():
  if '--record' in sys.argv:(HERE/n).write_text(s, encoding="utf-8")
  else:assert (HERE/n).read_text(encoding="utf-8")==s,('record drift',n)
 print(logs[0]);print(f'PASS {len(FACTS)} static corruptions; 4 Rust mutants; repeated objects equal; target {len(raw)} / candidate {len(candidate)} bytes; {len(relocations)} compiler relocations')
if __name__=='__main__':main()
