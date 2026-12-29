#!/usr/bin/env python3
"""Static target authentication and independently authored Rust checks; no target execution."""
import hashlib,io,json,pathlib,subprocess,sys
import capstone
from elftools.elf.elffile import ELFFile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
START,END=0x24c9000,0x24c91fd
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WORK=ROOT/'work/w18/deque-search'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def get(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))
FACT_TEXT='''24c900b|mov|rax, qword ptr [rdi + 0x18]
24c9015|je|0x24c9084
24c9017|mov|r14, qword ptr [rdi]
24c901a|mov|r13, qword ptr [rdi + 0x10]
24c9023|cmovae|rcx, r14
24c9027|sub|r13, rcx
24c902a|sub|r14, r13
24c9030|sub|r12, r14
24c9033|jbe|0x24c908c
24c9035|mov|rdi, qword ptr [rdi + 8]
24c9039|mov|edx, 0x14
24c905a|je|0x24c91eb
24c9060|cmp|eax, 0xff
24c9065|jne|0x24c913f
24c906b|cmp|r12, 1
24c9084|xor|r14d, r14d
24c9087|xor|r13d, r13d
24c90a1|add|rbp, qword ptr [rdi + 8]
24c90a8|mov|eax, 1
24c90b0|je|0x24c91eb
24c90c6|shr|rbx, 1
24c90c9|add|r13, rbx
24c90d4|add|rdi, r13
24c90d7|shl|rdi, 4
24c90de|mov|edx, 0x14
24c90f1|cmovg|r13, r12
24c90f5|sub|r14, rbx
24c90fc|ja|0x24c90c0
24c9110|mov|edx, 0x14
24c9120|je|0x24c9135
24c9122|shr|eax, 0x1f
24c9125|add|r13, rax
24c912b|mov|eax, 1
24c9135|xor|eax, eax
24c9176|shr|rbp, 1
24c9179|add|r13, rbp
24c9187|shl|rdi, 4
24c918e|mov|edx, 0x14
24c91a5|cmovg|r13, rbx
24c91a9|sub|r12, rbp
24c91b0|ja|0x24c9170
24c91c4|mov|edx, 0x14
24c91d8|shr|ecx, 0x1f
24c91db|add|r13, rcx
24c91e5|setne|al
24c91e8|add|r14, r13
24c91eb|mov|rdx, r14'''
FACTS={int(a,16):(m,o) for a,m,o in (s.split('|') for s in FACT_TEXT.splitlines())}
def check(raw):
 ins=list(md.disasm(raw,START));assert sum(i.size for i in ins)==len(raw)
 obs={i.address:(i.mnemonic,i.op_str) for i in ins}
 for a,v in FACTS.items():assert obs.get(a)==v,(hex(a),obs.get(a),v)
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in obs
 return ins

def main():
 assert sys.argv[1:] in ([],['--record'])
 WORK.mkdir(parents=True,exist_ok=True)
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==PIN
 elf=ELFFile(io.BytesIO(data));raw=get(elf,START,END-START);ins=check(raw)
 _,rows=eh_frame_records(data,sections(data));fdes={f['start']:f['end'] for f in rows}
 assert fdes[START]==END and fdes[0x2dcd870]==0x2dcdd07 and fdes[0x2c76380]==0x2c766dc
 for site,dest in [(0x2dcd96c,START),(0x2c76413,0x2dcd870)]:
  i=list(md.disasm(get(elf,site,5),site))[0];assert i.mnemonic=='call' and i.operands[0].imm==dest
 for a in FACTS:
  i=next(i for i in ins if i.address==a);bad=bytearray(raw);bad[a-START+i.size-1]^=1
  try:check(bad)
  except AssertionError:pass
  else:raise AssertionError(('accepted corruption',hex(a)))
 rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 r=rel[0x64dfb50];assert r['r_info_type']==6 and r['r_addend']==0
 assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name=='memcmp'
 calls=[]
 def call_slot(i):
  assert i.operands[0].type==capstone.x86.X86_OP_MEM
  assert i.operands[0].mem.base==capstone.x86.X86_REG_RIP
  return i.address+i.size+i.operands[0].mem.disp
 for i in ins:
  if i.mnemonic=='call':
   assert call_slot(i)==0x64dfb50;calls.append(hex(i.address))
   bad=bytearray(i.bytes);bad[-1]^=1
   assert call_slot(next(md.disasm(bad,i.address)))!=0x64dfb50
 assert len(calls)==5
 command=['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',str(HERE/'probe.rs')]
 for name in ['a','b']:run(command+['-o',str(WORK/f'{name}.o')])
 objbytes=(WORK/'a.o').read_bytes();assert objbytes==(WORK/'b.o').read_bytes()
 obj=ELFFile(io.BytesIO(objbytes));candidate=obj.get_section_by_name('.text.deque_search').data()
 sym=next(s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='deque_search')
 assert sym['st_value']==0 and sym['st_size']==len(candidate)
 rs=obj.get_section_by_name('.rela.text.deque_search');syms=obj.get_section(rs['sh_link'])
 relocations=[dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=syms.get_symbol(r['r_info_sym']).name) for r in rs.iter_relocations()]
 assert all(r['symbol']=='memcmp' and r['type']==9 and r['addend']==-4 for r in relocations)
 logs=[]
 for opt in ['0','3']:
  run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(HERE/'check.rs'),'-o',str(WORK/f'check{opt}')])
  logs.append(run([str(WORK/f'check{opt}')]).strip())
 assert logs[0]==logs[1]
 mutations=[('stride','mid * 48','mid * 47'),('width','key, 20','key, 19'),('split-index','found.index += first','found.index += 0'),('equal-pivot','missing: 0, index: first','missing: 1, index: first'),('signed-result','ordering < 0','ordering > 0')]
 rejected=[]
 for label,old,new in mutations:
  folder=WORK/label;folder.mkdir(exist_ok=True)
  original=(HERE/'probe.rs').read_text(encoding="utf-8");assert old in original
  (folder/'probe.rs').write_text(original.replace(old,new), encoding="utf-8")
  (folder/'check.rs').write_text((HERE/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
  run(['rustc','--edition=2024','-C','opt-level=3',str(folder/'check.rs'),'-o',str(folder/'check')])
  result=subprocess.run([str(folder/'check')],capture_output=True,text=True)
  assert result.returncode==101 and 'assertion `left == right` failed' in result.stderr,(label,result.returncode,result.stderr)
  rejected.append(label)
 result=dict(target_sha256=PIN,target_fde=[hex(START),hex(END)],target_body_sha256=sha(raw),target_length=len(raw),candidate_length=len(candidate),candidate_sha256=sha(candidate),source_sha256=sha((HERE/'probe.rs').read_bytes()),raw_equal=raw==candidate,comparison='extent-mismatch' if len(raw)!=len(candidate) else 'unmatched',normalization_masks=[],repeat_objects_equal=True,static_facts=len(FACTS),instruction_corruptions_rejected=len(FACTS),call_slot_corruptions_rejected=5,target_calls=calls,target_import=dict(slot='0x64dfb50',type=6,symbol='memcmp',addend=0),source_relocations=relocations,tests=logs,source_mutations_rejected=rejected,tools=dict(rustc=run(['rustc','--version']).strip(),binutils=run(['objdump','--version']).splitlines()[0],capstone=capstone.__version__))
 outputs={'comparison.json':json.dumps(result,indent=2)+'\n','original.tsv':'address\tbytes\tinstruction\n'+''.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\n' for i in ins),'compiler.txt':run(['objdump','-dr','-Mintel',str(WORK/'a.o')]).replace(str(WORK),'work/w18/deque-search')}
 for name,value in outputs.items():
  value='\n'.join(s.rstrip() for s in value.splitlines())+'\n'
  if '--record' in sys.argv:(HERE/name).write_text(value, encoding="utf-8")
  else:assert (HERE/name).read_text(encoding="utf-8")==value,('replay mismatch',name)
 print(logs[0]);print(f'PASS debug/optimized; {len(FACTS)} instruction and 5 call-slot corruptions; 5 Rust mutations rejected; two objects identical; target {len(raw)} / candidate {len(candidate)} bytes; {result["comparison"]}; no masks')
if __name__=='__main__':main()
