#!/usr/bin/env python3
"""MIT. Static ELF comparison plus tests of independently compiled Rust only."""
import hashlib, io, json, platform, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
sys.dont_write_bytecode=True
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
A=0x3d9adb0; END=0x3d9af7d; SLOT=0x64df4a0
FLAGS=['--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','overflow-checks=off']
EXPECTED='''
4478a2a mov eax, dword ptr [rbx + 0x50]
4478a35 movzx eax, byte ptr [rbx + 0x48]
4478a39 lea ecx, [rax - 0x13]
4478a3c cmp ecx, 8
4478a3f jae 0x44792e5
4478a7e call 0x3d9c150
4478a83 movups xmm0, xmmword ptr [rsp + 0x18]
4478a88 movaps xmmword ptr [rsp + 0x60], xmm0
4478a8d mov rax, qword ptr [rsp + 0x28]
4478a92 mov qword ptr [rsp + 0x70], rax
4478a9f lea rsi, [rsp + 0x60]
4478aa4 call 0x3cc5ab0
3cc5abd mov rdi, qword ptr [rsi + 8]
3cc5ac1 mov rsi, qword ptr [rsi + 0x10]
3cc5acf cmp rsi, 2
3cc5ad3 jae 0x3cc5b71
3cc5ad9 mov rdi, r14
3cc5adc call 0x3d9adb0
3cc5ae8 mov rdx, qword ptr [r14 + 0x10]
3cc5aec cmp rdx, 0x40
3cc5af0 jbe 0x3cc5b34
3cc5b1a call 0x3895120
3cc5b53 call 0x4566240
3cc5b71 cmp rsi, 0x15
3cc5b75 jae 0x3cc5b8b
3cc5b7c mov edx, 1
3cc5b81 call 0x436cfe0
3cc5b86 jmp 0x3cc5ad9
3cc5b96 jmp 0x3cc5ad9
436d07b mov edx, 0x14
436d083 call rbp
436d085 test eax, eax
436d087 jns 0x436d066
436d0e5 mov edx, 0x14
436d0ed call rbp
436d0f5 js 0x436d0b0
'''
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=True).stdout

def main():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
 elf=ELFFile(io.BytesIO(data));sections=list(elf.iter_sections())
 def off(a,n=1):
  s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  return s['sh_offset']+a-s['sh_addr']
 def raw(a,b):return data[off(a,b-a):off(a,b-a)+b-a]
 rel={r['r_offset']:r for s in sections if s['sh_type']=='SHT_RELA' for r in s.iter_relocations()}
 for a,t in [(0x64e0918,0x64f06c0),(0x64f06c0,0x17785f0),(SLOT,0x635de30)]:
  assert rel[a]['r_info_type']==8 and rel[a]['r_addend']==t
 _,fs,_=fde_extents(data);fs={f['start']:f for f in fs}
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 bounds=[(A,END),(0x3cc5ab0,0x3cc5bc3),(0x436cfe0,0x436d110),(0x44789d0,0x447946b)]
 ins={};bodies=[]
 for a,b in bounds:
  f=fs[a];assert f['end']==b,(hex(a),f)
  ii=list(md.disasm(raw(a,b),a));assert sum(i.size for i in ii)==b-a
  ins.update({i.address:i for i in ii})
  bodies.append(dict(start=hex(a),end=hex(b),offset=hex(off(a)),fde=hex(f['fde']),lsda=hex(f['lsda']) if f['lsda'] else None,sha256=sha(raw(a,b))))
 selected=[]
 for line in EXPECTED.strip().splitlines():
  a,expected=line.split(' ',1);i=ins[int(a,16)]
  assert (i.mnemonic+' '+i.op_str).strip()==expected,(line,i.mnemonic,i.op_str)
  selected.append(i)
 def rip(a):
  i=ins[a];return next(i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP)
 assert rip(0x4478a23)==0x64e0918
 assert rip(0x3d9ae7a)==SLOT and rip(0x3d9ae8d)==SLOT
 # The smaller-array callee compares exactly the first 20 bytes via a dynamic symbol.
 cmp_slot=rip(0x436d01e);r=rel[cmp_slot]
 assert r['r_info_type']==6
 assert elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name=='memcmp'
 large_slot=rip(0x3cc5b90);assert rel[large_slot]['r_info_type']==8
 for a,i in ins.items():
  if A<=a<END and i.mnemonic.startswith("j"):
   assert A<=i.operands[0].imm<END and i.operands[0].imm in ins
 target=raw(A,END)
 with tempfile.TemporaryDirectory(prefix='assets-dedup-',dir=ROOT/'work') as tmp:
  tmp=Path(tmp);objects=[]
  for n in (1,2):
   out=tmp/f'build{n}.o';run(['rustc',*FLAGS,str(P/'helper.rs'),'-o',str(out)]);objects.append(out.read_bytes())
  assert objects[0]==objects[1]
  obj=ELFFile(io.BytesIO(objects[0]));source=obj.get_section_by_name('.text.retain_last_in_run').data()
  reloc=obj.get_section_by_name('.rela.text.retain_last_in_run');sym=obj.get_section(obj.get_section_index('.symtab'))
  fixups=[];linked=bytearray(source)
  for r in reloc.iter_relocations():
   assert r['r_info_type']==9 and r['r_addend']==-4
   assert sym.get_symbol(r['r_info_sym']).name=='release_payload'
   o=r['r_offset'];linked[o:o+4]=struct.pack('<i',SLOT+r['r_addend']-(A+o))
   fixups.append(dict(offset=o,type='R_X86_64_GOTPCREL',symbol='release_payload',slot=hex(SLOT),resolved_target='0x635de30',addend=-4))
  assert [r['offset'] for r in fixups]==[204,224]
  assert len(source)==len(target)==461
  assert bytes(linked)==target,'full helper mismatch'
  controls=[]
  # Compare every byte, including both relocation operands. No masks.
  for o in [15,20,38,64,93,152,165,204,224,252,342,401,421,445,460]:
   bad=bytearray(target);bad[o]^=1;assert bad!=linked;controls.append(o)
  for slot in [SLOT-8,SLOT+8]:
   bad=bytearray(source)
   for r in fixups:
    o=r['offset'];bad[o:o+4]=struct.pack('<i',slot-4-(A+o))
   assert bad!=target
  test=tmp/'tests';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(P/'tests.rs'),'-o',str(test)])
  test_output=run([str(test),'--nocapture','--test-threads=1'])
  # A plausible wrong interpretation (keep first) must fail the independent oracle.
  (tmp/'helper.rs').write_text((P/'helper.rs').read_text(encoding="utf-8").replace('std::mem::swap(later, earlier);','// negative control: keep first'), encoding="utf-8")
  (tmp/'tests.rs').write_text((P/'tests.rs').read_text(encoding="utf-8"), encoding="utf-8")
  wrong=tmp/'wrong';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(tmp/'tests.rs'),'-o',str(wrong)])
  failed=subprocess.run([str(wrong),'--test-threads=1'],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
  assert failed.returncode!=0 and 'assertion `left == right` failed' in failed.stdout
 def row(i):return f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
 result=dict(target=SHA,functions=bodies,helper_disassembly=[row(i) for a,i in sorted(ins.items()) if A<=a<END],caller_instructions=[row(i) for i in selected],
  helper_cfg=[[hex(i.address),i.mnemonic,hex(i.operands[0].imm)] for a,i in sorted(ins.items()) if A<=a<END and i.mnemonic.startswith('j')],
  source_sha256=sha((P/'helper.rs').read_bytes()),source_body_sha256=sha(source),target_body_sha256=sha(target),linked_body_sha256=sha(linked),
  comparison=dict(source_bytes=461,target_bytes=461,raw_equal_bytes=sum(x==y for x,y in zip(source,target)),relocation_resolved_equal_bytes=461,masks=[],fixups=fixups,two_objects_identical=True),
  sort=dict(memcmp_slot=hex(cmp_slot),large_sort_slot=hex(large_slot),large_sort_target=hex(rel[large_slot]['r_addend']),large_sort_semantics='not analyzed'),
  controls=dict(mutated_byte_offsets=controls,wrong_slot_bindings_rejected=2,first_wins_rejected=True),
  tools=dict(rustc=run(['rustc','--version']).strip(),python=platform.python_version(),capstone=capstone.__version__),build_flags=FLAGS)
 out=json.dumps(result,indent=2)+'\n'
 if '--record' in sys.argv:(P/'observations.json').write_text(out, encoding="utf-8")
 else:assert (P/'observations.json').read_text(encoding="utf-8")==out,'observation drift'
 print('Target:',SHA);print('Complete helper: 453/461 raw equal; 461/461 after two GOTPCREL resolutions; no masks.')
 print('Two fresh builds identical; 15 byte corruptions and two wrong slot bindings rejected.')
 print('First-wins Rust negative control rejected.');print(test_output.strip())
if __name__=='__main__':main()
