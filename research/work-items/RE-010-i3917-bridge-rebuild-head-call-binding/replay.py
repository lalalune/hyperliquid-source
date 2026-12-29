#!/usr/bin/env python3
"""Static independent call placement; never loads or executes target code."""
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/worker32-r9'
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x169e5a0,0x169e649
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args):return subprocess.run(args,cwd=ROOT,check=True,capture_output=True).stdout

def collect():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==DIGEST
 secs=sections(data);_,fdes=eh_frame_records(data,secs)
 def read(blob,va,n):
  s,=[s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
  off=s['offset']+va-s['address'];return blob[off:off+n]
 fde={f['start']:f for f in fdes}
 assert fde[START]['end']==END
 target=read(data,START,END-START)
 # The entire compared window is unavailable to the binding resolver.
 held=bytearray(data)
 s,=[s for s in secs if s['address']<=START< s['address']+s['size']]
 off=s['offset']+START-s['address'];held[off:off+len(target)]=bytes(len(target))
 assert read(held,START,len(target))==bytes(len(target))
 md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
 def instructions(start):
  f=fde[start];b=read(held,start,f['end']-start)
  ins=list(md.disasm(b,start));assert sum(i.size for i in ins)==len(b)
  return ins
 pad=instructions(0x169de60);tail=instructions(0x169e1d0)
 growth=next(i for i in pad if i.mnemonic=='call')
 assert growth.address==0x169de8a and growth.operands[0].type==3
 slot=growth.address+growth.size+growth.operands[0].mem.disp
 # Dispatch class 2 selects the raw-token tail, independently of head_append.
 table=read(held,0x47b770,20)
 branches=[0x47b770+x for x in struct.unpack('<5i',table)]
 branch=branches[2]
 edge=next(i for i in tail if i.address>=branch and i.mnemonic=='call')
 assert edge.address==0x169e2b3 and edge.operands[0].type==2
 writer=edge.operands[0].imm
 elf=ELFFile(io.BytesIO(held));rela=elf.get_section_by_name('.rela.dyn')
 binding,=[r for r in rela.iter_relocations() if r['r_offset']==slot]
 assert binding['r_info_type']==8
 helper=binding['r_addend'];assert helper==0x169c890 and writer==0x169df80
 # Raw token writer independently uses the same word-vector growth slot.
 calls=[]
 for i in instructions(writer):
  if i.mnemonic=='call' and i.operands[0].type==3:
   op=i.operands[0]
   if i.reg_name(op.mem.base)=='rip' and i.address+i.size+op.mem.disp==slot:calls.append(hex(i.address))
 assert len(calls)==4
 old=ROOT/'research/work-items/RE-002-node115-vendor-census'
 row=json.loads((old/'census.json').read_text(encoding="utf-8"))['records'][62]
 assert row['start']==START and row['end']==END
 source=(old/'bodies.bin').read_bytes()[row['source_offset']:row['source_offset']+END-START]
 assert sha(source)==row['source_body_sha256']=='4805908c4a0f8e7f941e4020ed341545459054a6eb3ae1b1b5e4da84c7fd86e9'
 rel=row['relocations'];assert rel==[{'offset':38,'kind':9,'width':4,'addend':-4},{'offset':111,'kind':4,'width':4,'addend':-4}]
 def place(src,destinations):
  assert len(src)==END-START
  out=bytearray(src)
  for r,dest in zip(rel,destinations):
   field=r['offset'];assert 0<=field<=len(src)-4
   struct.pack_into('<i',out,field,dest+r['addend']-(START+field))
  return bytes(out)
 placed=place(source,[slot,writer]);assert placed==target
 # Resolver output above is fixed before this first comparison with target bytes.
 controls=0
 for n in range(len(source)):
  if any(r['offset']<=n<r['offset']+4 for r in rel):continue
  m=bytearray(source);m[n]^=1;assert place(m,[slot,writer])!=target;controls+=1
 for index in range(2):
  for delta in [-1,1]:
   dest=[slot,writer];dest[index]+=delta;assert place(source,dest)!=target;controls+=1
 try:place(source[:-1],[slot,writer])
 except AssertionError:controls+=1
 else:raise AssertionError('truncated source accepted')
 # Self recursion is a resolved intra-section edge, not a masked relocation.
 direct=[i for i in md.disasm(source,START) if i.mnemonic=='call' and i.operands[0].type==2]
 assert [(i.address,i.operands[0].imm) for i in direct]==[(0x169e638,START)]
 selected=[START,0x169de60,0x169e1d0,writer,helper]
 records={'target_sha256':DIGEST,'target_file_offset':hex(off),'fdes':[fde[a] for a in selected],
 'body_hashes':{hex(a):sha(read(data,a,fde[a]['end']-a)) for a in selected},
 'source_sha256':sha(source),'source_provenance':str(old.relative_to(ROOT))+'/census.json records[62]',
 'dispatch_table':table.hex(),'dispatch_targets':[hex(x) for x in branches],
 'independent_edges':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in [growth,edge]],
 'writer_growth_xrefs':calls,'growth_got':hex(slot),'growth_addend':hex(helper),
 'relocations':[dict(r,destination=hex(d)) for r,d in zip(rel,[slot,writer])],
 'raw_equal_bytes':sum(a==b for a,b in zip(source,target)),'placed_equal_bytes':len(target),
 'denominator_bytes':len(target),'masks':[],'negative_controls':controls,
 'placed_sha256':sha(placed),'self_call':[hex(direct[0].address),hex(START)]}
 asm='\n'.join(f'{i.address:08x} {i.bytes.hex():<32} {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(target,START))+'\n'
 return records,asm,source,placed

def compile(src,out,obj=False):
 args=['rustc','--edition=2021','--crate-name','bridge_head','-C','opt-level=3','--remap-path-prefix',str(ROOT)+'=.',str(src),'-o',str(out)]
 if obj:args+=['--crate-type=lib','--emit=obj']
 return run(args)

def fresh():
 compile(P/'head.rs',W/'a.o',True);compile(P/'head.rs',W/'b.o',True)
 a=(W/'a.o').read_bytes();assert a==(W/'b.o').read_bytes()
 elf=ELFFile(io.BytesIO(a));symtab=elf.get_section_by_name('.symtab')
 sym,=[s for s in symtab.iter_symbols() if 'append_head' in s.name and s['st_info']['type']=='STT_FUNC']
 idx=sym['st_shndx'];code=elf.get_section(idx).data()[sym['st_value']:sym['st_value']+sym['st_size']]
 rel=[]
 for sec in elf.iter_sections():
  if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
   for r in sec.iter_relocations():rel.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name})
 return {'object_sha256':sha(a),'body_sha256':sha(code),'bytes':len(code),'relocations':rel},code

def main():
 W.mkdir(parents=True,exist_ok=True)
 records,asm,source,placed=collect();comp,code=fresh()
 assert records==json.loads((P/'records.json').read_text(encoding="utf-8"))
 assert asm==(P/'observations.asm').read_text(encoding="utf-8")
 assert comp==json.loads((P/'fresh.json').read_text(encoding="utf-8"))
 assert code==bytes.fromhex((P/'fresh.hex').read_text(encoding="utf-8"))
 assert placed==bytes.fromhex((P/'placed.hex').read_text(encoding="utf-8"))
 assert source==bytes.fromhex((P/'source.hex').read_text(encoding="utf-8"))
 assert sum(a==b for a,b in zip(code,placed))==6
 compile(P/'check.rs',W/'check');print(run([str(W/'check')]).decode().strip())
 for name,old,new in [('endian','offset.to_be_bytes()','offset.to_le_bytes()'),('recursive-offset','child.append_head(output, 0)','child.append_head(output, offset)'),('word-position','word[28..]','word[..4]')]:
  text=(P/'head.rs').read_text(encoding="utf-8");assert text.count(old)==1
  (W/'head.rs').write_text(text.replace(old,new), encoding="utf-8");(W/'check.rs').write_text((P/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
  compile(W/'check.rs',W/name)
  result=subprocess.run([str(W/name)],cwd=ROOT,capture_output=True);assert result.returncode!=0
 print(json.dumps({'comparison':records,'fresh':comp,'rust_mutants_rejected':3},indent=2))
if __name__=='__main__':main()
