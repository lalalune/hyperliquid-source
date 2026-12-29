#!/usr/bin/env python3
"""Static ELF inspection plus execution of independently authored Rust only."""
import hashlib, io, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
os.chdir(ROOT); sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
assert __debug__, 'assertions required'
WRITE='--write' in sys.argv
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
for path,digest in inputs['files'].items(): assert sha(Path(path).read_bytes())==digest,path
data=Path('artifacts/node/115/hl-node').read_bytes();assert sha(data)==TARGET
secs=sections(data);_,fdes=eh_frame_records(data,secs);extents={f['start']:f['end'] for f in fdes}
def body(a,b):
 s=next(s for s in secs if s['flags']&4 and s['address']<=a<b<=s['address']+s['size'])
 off=s['offset']+a-s['address'];return data[off:off+b-a]
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True
bounds={0x3d517e0:0x3d51a52,0x3d51d10:0x3d51e9d,0x3d51f40:0x3d520cb,0x3d520d0:0x3d52264}
records=[];allins={}
for a,b in bounds.items():
 assert extents[a]==b
 raw=body(a,b);ins={i.address:i for i in md.disasm(raw,a)};allins.update(ins)
 assert sum(i.size for i in ins.values())==b-a
 edges=[];seen=set();todo=[a]
 while todo:
  pc=todo.pop()
  if pc in seen:continue
  assert pc in ins,(hex(a),hex(pc));seen.add(pc);i=ins[pc]
  if i.group(cs.CS_GRP_RET):continue
  if i.group(cs.CS_GRP_JUMP):
   assert i.operands[0].type==cs.x86.X86_OP_IMM
   target=i.operands[0].imm;edges.append([hex(pc),hex(target)]);todo.append(target)
   if i.mnemonic=='jmp':continue
  todo.append(pc+i.size)
 assert seen==set(ins)
 calls={hex(i.address):hex(i.operands[0].imm) for i in ins.values() if i.mnemonic=='call'}
 expected={0x43bd550,0x43bd910}|(set(bounds)-{a} if a==0x3d517e0 else set())
 assert {int(v,16) for v in calls.values()}==expected
 records.append(dict(start=hex(a),end=hex(b),sha256=sha(raw),instructions=len(ins),calls=calls,branch_edges=edges))
# Direct input-to-writer path in the TWAP cancel encoder; not a global xref census.
xrefs={0x46abfa4:0x3d517e0,0x46abfde:0x3d517e0}
assert extents[0x46abec0]==0x46ac018
for a,d in xrefs.items():
 i=next(md.disasm(body(a,a+5),a));assert i.mnemonic=='call' and i.operands[0].imm==d
anchors={
 0x3d517f0:'4881fa00010000',0x3d51810:'84d2',0x3d5182c:'c6430800',0x3d51830:'885309',
 0x3d5183c:'4881fa00000100',0x3d5184a:'e8c1040000',0x3d51855:'c64308cd',
 0x3d5185e:'48c1e820',0x3d51874:'c64308ce',0x3d5188b:'c64308cf',
 0x3d51891:'48b90300000026000000',0x3d5189b:'48894b08',0x3d5189f:'488903',
 0x3d518be:'41bf08000000',0x3d518f1:'48c70300000000',0x3d51925:'c60430cc',
 0x3d51934:'49897610',0x3d51941:'41bd01000000',0x3d51962:'4531ed',
 0x3d5196a:'488d0c36',0x3d519a5:'74a5',0x3d519d1:'c64308cc',
 0x3d51d37:'c60401cd',0x3d51d50:'4983f801',0x3d51d56:'4883c203',
 0x3d51dc9:'66c1c608',0x3d51dd1:'66893401',0x3d51e28:'4531f6',
 0x3d51f67:'c60401ce',0x3d51f80:'4883fa03',0x3d51ff9:'0fce',
 0x3d520f8:'c60401cf',0x3d52111:'4883fa07',0x3d5218c:'480fce',
}
def check_anchors(changes=None):
 for a,h in anchors.items():
  actual=(changes or {}).get(a,body(a,a+len(bytes.fromhex(h))))
  assert actual.hex()==h,hex(a)
check_anchors()
for a,h in anchors.items():
 raw=bytearray.fromhex(h);raw[-1]^=1
 try:check_anchors({a:bytes(raw)})
 except AssertionError:pass
 else:raise AssertionError('accepted corrupted operand')
# finish_grow byte-aligned layout refusal: new capacity must be <= isize::MAX.
assert extents[0x43bd550]==0x43bd639
assert body(0x43bd56d,0x43bd580).hex()=='48b900000000000000804c29f94939ce0f97c1'
obs='\n'.join(f'{a:#x} {allins[a].bytes.hex()} {allins[a].mnemonic} {allins[a].op_str}' for a in anchors)+'\n'
obs+='\n'.join(f'xref {a:#x} {body(a,a+5).hex()} -> {d:#x}' for a,d in xrefs.items())+'\n'

def expected(cap,n,fail,v):
 # Specification from checked width branches and stores, independent of Rust.
 bits=v.bit_length()
 width=0 if bits<=7 else next(w for w in (1,2,4,8) if bits<=8*w)
 tag=v if width==0 else {1:0xcc,2:0xcd,4:0xce,8:0xcf}[width]
 wire=bytes([tag])+(v.to_bytes(width,'big') if width else b'')
 out=bytes([0xa5])*n;req=[];status=2;current=cap
 for part,chunk in enumerate((wire[:1],wire[1:])):
  needed=len(out)+len(chunk)
  if needed>current:
   new=max(8,current*2,needed);req.append((current,new))
   if len(req)==fail:status=part;break
   current=new
  out+=chunk
 r=bytearray(range(0x90,0xa0));r[:8]=status.to_bytes(8,'little')
 if status<2:r[8:]=(0x2600000003).to_bytes(8,'little')
 else:
  r[8]=tag if width else 0
  if not width:r[9]=v
 return current,r.hex(),''.join(f'{a}:{b},' for a,b in req),out.hex()
def check_output(output):
 count=0;statuses=[0,0,0];sample=[]
 for line in output.splitlines():
  cap,n,fail,v,actual,r,req,wire=line.split(' ')
  cap,n,fail,v,actual=map(int,(cap,n,fail,v,actual))
  assert (actual,r,req,wire)==expected(cap,n,fail,v),(cap,n,fail,v,line)
  statuses[int.from_bytes(bytes.fromhex(r)[:8],'little')]+=1;count+=1
  if (cap,n,fail,v) in [(0,0,1,256),(0,0,0,256),(1,0,1,256),(2,0,1,256),(3,0,1,256),(0,0,2,2**32),(0,0,0,127),(0,0,0,128)]:sample.append(line.rstrip())
 assert count==147436,count
 return count,statuses,'\n'.join(sample)+'\n'
work=ROOT/'work/worker16-uint-result';work.mkdir(parents=True,exist_ok=True)
version=subprocess.check_output(['rustc','--version'],text=True).strip();assert version.startswith('rustc 1.95.0 ')
source=Path('src/node115-twap-action-wire/uint_result_growth.rs').read_text(encoding="utf-8")
probe=(P/'probe.rs').read_text(encoding="utf-8")
with tempfile.TemporaryDirectory(dir=work) as tmp:
 t=Path(tmp);(t/'probe.rs').write_text(probe, encoding="utf-8")
 (t/'candidate.rs').write_text(source, encoding="utf-8")
 subprocess.run(['rustc','--edition=2024','--test',str(t/'candidate.rs'),'-o',str(t/'unit')],check=True)
 subprocess.run([str(t/'unit')],check=True)
 def build(text,opt,run=True):
  (t/'candidate.rs').write_text(text, encoding="utf-8")
  cmd=['rustc','--edition=2024','-C',f'opt-level={opt}','-C','overflow-checks=yes','--crate-name','uint_growth_probe',str(t/'probe.rs')]
  subprocess.run(cmd+['-o',str(t/'probe')],check=True)
  return subprocess.check_output([str(t/'probe')],text=True) if run else None
 first=build(source,0);count,statuses,sample=check_output(first)
 second=build(source,3);assert second==first
 mutants=[('fixint_boundary','0..=127','0..=126'),('u16_boundary','256..=65535','256..=65534'),
 ('marker','(0xcd, 2)','(0xce, 2)'),('byte_order','value.to_be_bytes()','value.to_le_bytes()'),
 ('minimum_growth','max(8)','max(16)'),('data_status','{ 1 } else','{ 0 } else'),
 ('stale_padding','result[8] = marker;','result[8..].fill(0); result[8] = marker;')]
 for name,a,b in mutants:
  assert a in source
  output=build(source.replace(a,b),3)
  try:check_output(output)
  except AssertionError:pass
  else:raise AssertionError('accepted mutant '+name)
 # Keep a fresh, unmodified compiler object comparison as a negative result.
 (t/'candidate.rs').write_text(source, encoding="utf-8")
 subprocess.run(['rustc','--edition=2024','-C','opt-level=3','-C','overflow-checks=yes','--crate-name','uint_growth_probe','--emit=obj',str(t/'probe.rs'),'-o',str(t/'probe.o')],check=True)
 obj=ELFFile(io.BytesIO((t/'probe.o').read_bytes()));syms=obj.get_section_by_name('.symtab')
 candidates=[s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and 'write_uint' in s.name]
 assert len(candidates)==1,[s.name for s in candidates]
 sym=candidates[0];sec=obj.get_section(sym['st_shndx']);compiled=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
 reloc=[]
 for rs in obj.iter_sections():
  if rs['sh_type']=='SHT_RELA' and rs['sh_info']==sym['st_shndx']:
   table=obj.get_section(rs['sh_link'])
   for r in rs.iter_relocations():
    if sym['st_value']<=r['r_offset']<sym['st_value']+sym['st_size']:
     rsym=table.get_symbol(r['r_info_sym'])
     section=obj.get_section(rsym['st_shndx']).name if isinstance(rsym['st_shndx'],int) else None
     destination=rsym['st_value']+r['r_addend']+4
     referents=[s.name for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==rsym['st_shndx'] and s['st_value']==destination]
     reloc.append(dict(offset=r['r_offset']-sym['st_value'],type=r['r_info_type'],addend=r['r_addend'],symbol=rsym.name,symbol_type=rsym['st_info']['type'],section=section,section_function_referents=referents))
 comparison=dict(symbol=sym.name,compiler_size=len(compiled),compiler_sha256=sha(compiled),target_size=626,
                 target_sha256=sha(body(0x3d517e0,0x3d51a52)),raw_equal=compiled==body(0x3d517e0,0x3d51a52),
                 masks=[],placed_relocations=0,compiler_relocations=reloc)
 assert not comparison['raw_equal']
 summary=dict(target=TARGET,functions=records,static_operand_controls=len(anchors),rust_cases_per_build=count,
              status_counts=statuses,rust_mutants_rejected=len(mutants),output_sha256=sha(first.encode()),
              rustc=version,capstone=cs.__version__,compiler_comparison=comparison)
 for name,content in [('observations.txt',obs),('cases.txt',sample),('results.json',json.dumps(summary,indent=2)+'\n')]:
  if WRITE:(P/name).write_text(content, encoding="utf-8")
  else:assert (P/name).read_text(encoding="utf-8")==content,name
 if WRITE:(P/'compiler-body.bin').write_bytes(compiled)
 else:assert (P/'compiler-body.bin').read_bytes()==compiled
print(json.dumps({k:summary[k] for k in ['target','rust_cases_per_build','status_counts','rust_mutants_rejected','static_operand_controls','output_sha256','rustc']},sort_keys=True))
print('Unmodified compiler body:',len(compiled),'bytes; target: 626; raw identity: false; no relocation placement.')
