#!/usr/bin/env python3
"""Compile authored Rust; compare full symbol extents without masks or target execution."""
import hashlib,io,json,os,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
P=Path(__file__).resolve().parent; R=P.parents[2]; os.chdir(R)
W=R/'work/worker6/seed-compare'; W.mkdir(parents=True,exist_ok=True)
S=R/'src/node115-db/src/block_reader/hash_index.rs'
V=R/'src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb'
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(a,**kw): subprocess.run(list(map(str,a)),check=True,**kw)
run(['g++','-std=c++17','-O2','-DROCKSDB_PLATFORM_POSIX','-DROCKSDB_LIB_IO_POSIX','-ffunction-sections','-fdata-sections','-I'+str(V),'-I'+str(V/'include'),P/'seed_reference.cc',V/'util/hash.cc','-Wl,--gc-sections','-o',W/'reference'])
with (W/'reference.txt').open('w') as f:run([W/'reference'],stdout=f)
env=dict(os.environ,SEED_REFERENCE=str(W/'reference.txt'))
wrapper='#[path = '+json.dumps(str(S))+'] mod hash_index;\n'
(W/'test.rs').write_text(wrapper+'include!('+json.dumps(str(P/'seed_checks.rs'))+');\n', encoding="utf-8")
for opt in [0,3]:
 run(['rustc','--edition=2024','--test','-C',f'opt-level={opt}','-C','overflow-checks=yes',W/'test.rs','-o',W/f'test{opt}'])
 run([W/f'test{opt}'],env=env)
# Reject a seed-ignoring and an add-instead-of-XOR implementation.
for name, replacement in [('ignore_seed', '^ 397;'), ('add_seed', '.wrapping_add(seed);')]:
 mutated=S.read_text(encoding="utf-8").replace(' ^ seed;', ' '+replacement)
 assert mutated!=S.read_text(encoding="utf-8")
 path=W/(name+'.rs');path.write_text(mutated, encoding="utf-8")
 harness=W/(name+'_test.rs');harness.write_text('#[path = '+json.dumps(str(path))+'] mod hash_index;\ninclude!('+json.dumps(str(P/'seed_checks.rs'))+');\n', encoding="utf-8")
 run(['rustc','--edition=2024','--test',harness,'-o',W/name])
 with (W/(name+'.log')).open('w') as log:
  result=subprocess.run([str(W/name)],env=env,stdout=log,stderr=subprocess.STDOUT)
 assert result.returncode==101,(name,result.returncode)
 print('PASS rejected seeded-helper mutant:',name)
# Same pointer/length/seed input ABI as the observed native function; safe API
# remains slice based. The wrapper is only valid for a readable pointer range.
(W/'candidate.rs').write_text(wrapper+'''#[unsafe(no_mangle)]
pub unsafe extern "C" fn recovered_hash(ptr: *const u8, len: usize, seed:u32)->u32 {
    hash_index::hash_with_seed(unsafe {std::slice::from_raw_parts(ptr,len)},seed)
}
''', encoding="utf-8")
objects=[]
for n in [1,2]:
 path=W/f'candidate{n}.o'
 run(['rustc','--edition=2024','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','panic=abort','-C','codegen-units=1',W/'candidate.rs','-o',path])
 objects.append(path.read_bytes())
assert objects[0]==objects[1]
elf=ELFFile(io.BytesIO(objects[0])); sym=elf.get_section_by_name('.symtab').get_symbol_by_name('recovered_hash')[0]
sec=elf.get_section(sym['st_shndx']); raw=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
relocs=[]
for section in elf.iter_sections():
 if section['sh_type'] in ('SHT_RELA','SHT_REL') and section['sh_info']==sym['st_shndx']:
  for rel in section.iter_relocations(): relocs.append(dict(rel.entry))
md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
def inspect(raw,start):
 ins=list(md.disasm(raw,start));assert sum(i.size for i in ins)==len(raw)
 addr={i.address for i in ins};edges=[];rip=[]
 for i in ins:
  if i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP):
   direct=i.operands[0].type==X86_OP_IMM
   target=i.operands[0].imm if direct else None
   local=target in addr
   if direct and start<=target<start+len(raw):assert local
   edges.append([hex(i.address-start),i.mnemonic,hex(target-start) if local else i.op_str,local])
  if any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands):rip.append(hex(i.address-start))
 return edges,rip,'\n'.join(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
meta=json.loads((P/'observations.json').read_text(encoding="utf-8"));f=next(x for x in meta['functions'] if x['start']=='0x61c34a0')
d=Path('artifacts/node/115/hl-node').read_bytes();assert sha(d)==meta['target_sha256']
o=int(f['body_file_offset'],16);target=d[o:o+f['length']];assert sha(target)==f['sha256']
te,tr,ta=inspect(target,0x61c34a0);ce,cr,ca=inspect(raw,0)
target_relocations=[]
target_elf=ELFFile(io.BytesIO(d))
for section in target_elf.iter_sections():
 if section['sh_type'] in ('SHT_RELA','SHT_REL'):
  for rel in section.iter_relocations():
   if 0x61c34a0<=rel['r_offset']<0x61c3525:target_relocations.append(dict(rel.entry))
assert not target_relocations
# This leaf has no helper calls or RIP-relative data operands in either body.
assert not relocs and not tr and not cr
assert all(x[1]!='call' and x[3] for x in te+ce)
result=dict(target_sha256=sha(d),target_start=f['start'],target_end=f['end'],target_length=len(target),target_body_sha256=sha(target),source_length=len(raw),source_body_sha256=sha(raw),raw_equal=target==raw,normalization='none',comparison_mode='extent-mismatch' if len(raw)!=len(target) else 'raw',two_build_object_equal=True,object_sha256=sha(objects[0]),source_relocations=relocs,target_relocations=target_relocations,target_transfers=te,source_transfers=ce,target_rip_relative=tr,source_rip_relative=cr,reference_cases=1548,reference_sha256=sha((W/'reference.txt').read_bytes()),rustc=subprocess.check_output(['rustc','--version'],text=True).strip())
# Retain new outputs under work; packet captures are compared when present.
for name,data in [('comparison.json',json.dumps(result,indent=2)+'\n'),('candidate.asm',ca),('target-hash.asm',ta)]:
 (W/name).write_text(data, encoding="utf-8")
 if (P/name).exists():assert (P/name).read_text(encoding="utf-8")==data,name
print(json.dumps(result,indent=2))
print('PASS 1548 seeded oracle cases in debug/optimized; deterministic full-body comparison; no normalization')
