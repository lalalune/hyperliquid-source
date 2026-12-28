#!/usr/bin/env python3
"""MIT. Static target reading; builds/runs only the independent Rust model."""
import hashlib, io, json, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x294cc60,0x294cea8
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
# Source-to-native semantic checks, independent of the saved body hash.
A={
0x294cc80:('cmp','dword ptr [r14], 2'),0x294cc84:('jne','0x294cd40'),
0x294cc8a:('mov','rax, qword ptr [r14 + 0x20]'),0x294cc91:('je','0x294ce41'),
0x294cc97:('mov','rcx, qword ptr [r14 + 0x18]'),0x294cc9b:('lea','rdx, [rcx + 1]'),
0x294cc9f:('mov','rsi, qword ptr [r14 + 8]'),0x294cca3:('cmp','rdx, rsi'),
0x294cca6:('mov','edx, 0'),0x294ccab:('cmovb','rsi, rdx'),0x294ccb3:('neg','rsi'),
0x294ccb6:('lea','rdx, [rcx + rsi]'),0x294ccba:('inc','rdx'),
0x294ccbd:('mov','qword ptr [r14 + 0x18], rdx'),0x294ccc1:('dec','rax'),
0x294ccc4:('mov','qword ptr [r14 + 0x20], rax'),
0x294cccb:('shl','rax, 7'),0x294cccf:('lea','r8, [rax + rcx*8]'),
0x294cd2c:('cmp','r9, 2'),0x294cd30:('jne','0x294cde0'),
0x294cd36:('jmp','0x294ce41'),0x294cd4d:('call','0x244a820'),
0x294cd57:('test','rdi, rdi'),0x294cd5a:('je','0x294cdc2'),
0x294cd61:('shl','r8, 7'),0x294cdba:('cmp','r9, 2'),
0x294cdbe:('jne','0x294cde0'),0x294cdc0:('jmp','0x294ce41'),
0x294cdc2:('mov','r9d, 2'),0x294cdd8:('je','0x294ce41'),
0x294cde0:('xorpd','xmm0, xmm0'),0x294cde4:('ucomisd','xmm2, xmm0'),
0x294cde8:('jne','0x294ce4f'),0x294cdea:('jp','0x294ce4f'),
0x294cdf0:('unpckhpd','xmm0, xmm2'),0x294cdf4:('xorpd','xmm1, xmm1'),
0x294cdf8:('ucomisd','xmm0, xmm1'),0x294cdfc:('jne','0x294ce4f'),
0x294cdfe:('jp','0x294ce4f'),0x294ce00:('test','rcx, rcx'),
0x294ce03:('jne','0x294ce4f'),0x294ce05:('test','rdx, rdx'),
0x294ce08:('jne','0x294ce4f'),0x294ce0a:('test','sil, 1'),0x294ce0e:('jne','0x294ce4f'),
0x294ce10:('pshufd','xmm0, xmmword ptr [rsp + 0x10], 0xee'),
0x294ce17:('movq','rsi, xmm0'),0x294ce1c:('test','rsi, rsi'),
0x294ce1f:('je','0x294cc80'),0x294ce25:('mov','rdi, r12'),
0x294ce28:('xor','edx, edx'),0x294ce3c:('jmp','0x294cc80'),
0x294ce46:('mov','qword ptr [rax], 2'),0x294ce4d:('jmp','0x294ce99'),
0x294ce96:('mov','qword ptr [rax], r9'),0x294cea7:('ret',''),
# Every payload load and output store is pinned below, covering all 128 bytes.
}
RING={0x294ccd3:('r9',8),0x294ccd8:('r13',16),0x294ccdd:('rcx',24),
0x294cce2:('rdx',48),0x294ccf7:('rdx',56),0x294ccfc:('r15',64),
0x294cd01:('rsi',72),0x294cd13:('r12',96),0x294cd18:('rbp',104),0x294cd24:('rbx',128)}
TREE={0x294cd65:('r9',0),0x294cd69:('r13',8),0x294cd6e:('rcx',16),
0x294cd73:('rdx',40),0x294cd88:('rdx',48),0x294cd8d:('r15',56),
0x294cd92:('rsi',64),0x294cda4:('r12',88),0x294cda9:('rbp',96),0x294cdb5:('rbx',120)}
for group in (RING,TREE):
 for a,(reg,off) in group.items():
  suffix=f' + {off:#x}' if off>=10 else f' + {off}' if off else ''
  A[a]=('mov',f'{reg}, qword ptr [rdi + r8{suffix}]')
A.update({
0x294ccec:('movups','xmm0, xmmword ptr [rdi + r8 + 0x20]'),
0x294cd06:('movupd','xmm0, xmmword ptr [rdi + r8 + 0x50]'),
0x294cd1d:('movupd','xmm2, xmmword ptr [rdi + r8 + 0x70]'),
0x294cd7d:('movups','xmm0, xmmword ptr [rdi + r8 + 0x18]'),
0x294cd97:('movupd','xmm0, xmmword ptr [rdi + r8 + 0x48]'),
0x294cdae:('movupd','xmm2, xmmword ptr [rdi + r8 + 0x68]'),
0x294ce54:('mov','qword ptr [rax + 8], r13'),0x294ce58:('mov','qword ptr [rax + 0x10], rcx'),
0x294ce61:('movups','xmmword ptr [rax + 0x18], xmm0'),
0x294ce6a:('mov','qword ptr [rax + 0x28], rcx'),0x294ce6e:('mov','qword ptr [rax + 0x30], rdx'),
0x294ce72:('mov','qword ptr [rax + 0x38], r15'),0x294ce76:('mov','qword ptr [rax + 0x40], rsi'),
0x294ce80:('movdqu','xmmword ptr [rax + 0x48], xmm0'),0x294ce85:('mov','qword ptr [rax + 0x58], r12'),
0x294ce89:('mov','qword ptr [rax + 0x60], rbp'),0x294ce8d:('movupd','xmmword ptr [rax + 0x68], xmm2'),
0x294ce92:('mov','qword ptr [rax + 0x78], rbx')})

def semantic(body):
 ins=list(MD.disasm(body,START));by={i.address:i for i in ins}
 assert sum(i.size for i in ins)==END-START
 for a,want in A.items():
  assert a in by and (by[a].mnemonic,by[a].op_str)==want,hex(a)
 for i in ins:
  if i.group(capstone.CS_GRP_JUMP):
   assert i.operands[0].type==X86_OP_IMM and i.operands[0].imm in by
 return ins

def main():
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(blob).hexdigest()==SHA
 elf=ELFFile(io.BytesIO(blob))
 def read(a,n):
  for s in elf.iter_segments():
   if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
    o=a-s['p_vaddr']+s['p_offset'];return blob[o:o+n]
  raise AssertionError(hex(a))
 cies,fdes=eh_frame_records(blob)
 fde=[x for x in fdes if x['start']==START];assert len(fde)==1 and fde[0]['end']==END and fde[0]['lsda'] is None
 body=read(START,END-START);ins=semantic(body)
 # All calls in this function: one traversal helper and one allocator slot.
 calls=[i for i in ins if i.mnemonic=='call'];assert [i.address for i in calls]==[0x294cd4d,0x294ce30]
 allocator=calls[1];slot=allocator.address+allocator.size+allocator.disp;assert slot==0x64df4a0
 rel=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==slot]
 assert len(rel)==1 and rel[0]['r_info_type']==8 and rel[0]['r_addend']==0x635de30
 callers=[]
 for a in [0x236b523,0x236b7f2]:
  i=list(MD.disasm(read(a,5),a));assert len(i)==1 and i[0].mnemonic=='call' and i[0].operands[0].imm==START
  owner=[f for f in fdes if f['start']<=a<f['end']];assert len(owner)==1 and owner[0]['start']==0x236b500
  callers.append({'va':hex(a),'bytes':read(a,5).hex(),'fde':owner[0]})
 mutations=[0x294cc91,0x294ccab,0x294ccc1,0x294cccb,0x294cd2c,0x294cd61,
            0x294cdea,0x294cdfe,0x294ce0a,0x294ce1f,0x294ce25,0x294ce85]
 for a in mutations:
  changed=bytearray(body);changed[a-START]^=1
  try:semantic(changed)
  except AssertionError:pass
  else:raise AssertionError(f'accepted mutation {a:x}')
 raw='\n'.join(f'{i.address:08x} {i.bytes.hex():24s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
 records={'target_sha256':SHA,'fde':fde[0],'cie':cies[fde[0]['cie']],
          'body_sha256':hashlib.sha256(body).hexdigest(),'instructions':len(ins),
          'semantic_anchors':len(A),'caller_xrefs':callers,
          'calls':[{'va':hex(i.address),'bytes':i.bytes.hex(),'operand':i.op_str} for i in calls],
          'allocator':{'slot':hex(slot),'relocation_type':8,'target':'0x635de30'},
          'branches':[{'va':hex(i.address),'target':hex(i.operands[0].imm),'condition':i.mnemonic} for i in ins if i.group(capstone.CS_GRP_JUMP)],
          'mutation_vas':[hex(a) for a in mutations]}
 if '--record' in sys.argv:
  (HERE/'raw.txt').write_text(raw, encoding="utf-8");(HERE/'observations.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
 else:
  assert (HERE/'raw.txt').read_text(encoding="utf-8")==raw
  assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==records
 print(f'Target: {SHA}; complete FDE {START:#x}..{END:#x}: {len(body)} bytes, {len(ins)} instructions',flush=True)
 print(f'{len(A)} source/layout anchors, all direct CFG edges, 2 caller xrefs, 2 call targets; 12 mutations rejected',flush=True)
 work=ROOT/'work/worker41-round5/spot-filter';work.mkdir(parents=True,exist_ok=True)
 rust=['rustc','+1.95.0'];print(subprocess.check_output(rust+['--version'],text=True).strip(),flush=True)
 objects=[]
 for n in [1,2]:
  obj=work/f'model{n}.o';subprocess.run(rust+['--edition=2024','--crate-name','spot_filter','--crate-type=lib','-C','opt-level=3','--emit=obj',str(HERE/'model.rs'),'-o',str(obj)],check=True);objects.append(obj.read_bytes())
 assert objects[0]==objects[1]
 print('Two fresh model object builds identical: '+hashlib.sha256(objects[0]).hexdigest(),flush=True)
 test=work/'model-tests'
 subprocess.run(rust+['--edition=2024','--test',str(HERE/'model.rs'),'-o',str(test)],check=True)
 subprocess.run([str(test),'--test-threads=1'],check=True)
 # Mutate source semantics, freshly rebuild, and require the independent tests to fail.
 source=(HERE/'model.rs').read_text(encoding="utf-8")
 changes=[('f64::from_bits(r.0[13]) != 0.0','f64::from_bits(r.0[13]) > 0.0'),
 ('(r.0[8] & 1) != 0','r.0[8] != 0'),('if row.0[0] == 2','if row.0[0] == 3'),
 ('let capacity = row.0[10]','let capacity = row.0[9]'),
 ('release(row.0[11], capacity, 0)','release(row.0[12], capacity, 0)'),
 ('self.remaining -= 1','self.remaining -= 0'),
 ('index + 1 } else { 0','index + 1 } else { self.entries.len()')]
 for n,(old,new) in enumerate(changes):
  assert source.count(old)==1
  mutant=work/f'mutant{n}.rs';mutant.write_text(source.replace(old,new), encoding="utf-8")
  exe=work/f'mutant{n}'
  subprocess.run(rust+['--edition=2024','--test',str(mutant),'-o',str(exe)],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  result=subprocess.run([str(exe),'--test-threads=1'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=15)
  assert result.returncode==101, (n, result.returncode)
  (work/f'mutant{n}.log').write_bytes(result.stdout)
 print('7 source mutations rejected; 968 IEEE/presence combinations plus ownership, wrap, niche, and callback controls passed',flush=True)
 print('No target execution; no compiler-byte identity claim; tree traversal and allocator remain opaque callbacks.',flush=True)
if __name__=='__main__':main()
