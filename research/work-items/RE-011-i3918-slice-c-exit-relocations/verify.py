#!/usr/bin/env python3
"""MIT. Compare unmodified compiler bodies; never place target operands."""
import argparse, hashlib, io, json, struct, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
from byte_progress import compare
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROWS=[(0x4335960,'op_return',0x43354c0),(0x4335ad0,'op_revert',0x43354c0)]
def sha(b): return hashlib.sha256(b).hexdigest()
def require(v):
 if not v: raise ValueError('comparison rejected')
def build(source, name):
 out=ROOT/'work/slice-c-exits'/name
 subprocess.run(['rustc','+1.95.0','--crate-name','exit_dispatch','--crate-type','lib','-O','--emit=obj','-C','relocation-model=static',str(source),'-o',str(out)],check=True)
 e=ELFFile(io.BytesIO(out.read_bytes())); result={}
 for name in ['op_return','op_revert']:
  s=e.get_section_by_name('.text.'+name); r=e.get_section_by_name('.rela.text.'+name)
  fix,=r.iter_relocations(); symbol=e.get_section(r['sh_link']).get_symbol(fix['r_info_sym'])
  require((symbol.name,symbol['st_shndx'],fix['r_info_type'],fix['r_addend'])==('finish','SHN_UNDEF',4,-4))
  result[name]=(s.data(),{'offset':fix['r_offset'],'width':4,'kind':4,'addend':-4,'symbol':'finish'})
 return result

def qualify(body,target,r,start,dest):
 require(r['symbol']=='finish' and r['kind']==4 and r['addend']==-4)
 # Decode destination without writing either compared byte sequence.
 require(start+r['offset']+4+struct.unpack_from('<i',target,r['offset'])[0]==dest)
 c=compare(body,target,[r]); require(c['relocation_qualified']); return c

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--rebuild',action='store_true'); ap.add_argument('--record',action='store_true'); args=ap.parse_args()
 blob=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(sha(blob)==SHA)
 elf=ELFFile(io.BytesIO(blob)); ends={r['start']:r['end'] for r in fde_extents(blob)[1] if r['section']=='.text'}
 def read(a,n):
  s=next(s for s in elf.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
  return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 (ROOT/'work/slice-c-exits').mkdir(parents=True,exist_ok=True)
 first=build(P/'dispatch.rs','one.o'); require(first==build(P/'dispatch.rs','two.o'))
 records=[]; bodies=b''; controls=0
 def reject(fn):
  nonlocal controls
  try: fn()
  except (ValueError,struct.error): controls+=1; return
  raise AssertionError('negative control accepted')
 for start,name,dest in ROWS:
  b,r=first[name]; target=read(start,ends[start]-start); c=qualify(b,target,r,start,dest)
  records.append({'start':start,'end':ends[start],'symbol':name,'source_offset':len(bodies),'source_body_sha256':sha(b),'target_sha256':sha(target),'relocations':[r],'symbol_destinations':{'finish':dest},'comparison':c})
  bodies+=b
  changed=bytearray(target); changed[0]^=1
  reject(lambda:qualify(b,bytes(changed),r,start,dest))
  changed=bytearray(target); changed[r['offset']]^=1
  reject(lambda:qualify(b,bytes(changed),r,start,dest))
  reject(lambda:qualify(b,target[:-1],r,start,dest))
 # Compile independent wrong semantic variants; no byte editing of compiler output.
 for label,old,new,name in [('memory','0x250','0x258','op_return'),('fork','< 4','< 5','op_revert'),('exit','Return = 2','Return = 3','op_return')]:
  src=ROOT/'work/slice-c-exits'/f'{label}.rs'; src.write_text((P/'dispatch.rs').read_text().replace(old,new))
  b,r=build(src,label+'.o')[name]; start,_,dest=next(row for row in ROWS if row[1]==name)
  reject(lambda:qualify(b,read(start,ends[start]-start),r,start,dest))
 # Table ownership is independently checked in the target relocation records.
 rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
 tables=[]
 for base,ret,rev in [(0x6485ef8,0x4335960,0x4335ad0),(0x6486c60,0x4335960,0x4335ad0),(0x649eea0,0x546c1b0,0x546c310)]:
  for op,dest in [(0xf3,ret),(0xfd,rev)]:
   r=rels[base+8*op]; require(r['r_info_type']==8 and r['r_addend']==dest)
   tables.append({'table':base,'opcode':op,'slot':base+8*op,'destination':dest})
 result={'target_sha256':SHA,'source_sha256':sha((P/'dispatch.rs').read_bytes()),'records':records,'table_bindings':tables,'negative_controls':controls,'new_first_party_fdes':0,'dependency_fdes':2,'bytes':len(bodies),'non_relocation_differences':0,'two_builds_equal':True,'referenced_literals':[],'limitations':['finish callees not reconstructed','no linked-byte or full-component identity','table bindings observed, not rebuilt data windows']}
 text=json.dumps(result,indent=2)+'\n'
 if args.record:
  (P/'records.json').write_text(text); (P/'bodies.bin').write_bytes(bodies)
 else:
  require((P/'records.json').read_text()==text); require((P/'bodies.bin').read_bytes()==bodies)
 print(json.dumps({'dependency_fdes':2,'bytes':len(bodies),'raw_equal_bytes':sum(r['comparison']['raw_equal_bytes'] for r in records),'non_relocation_differences':0,'negative_controls':controls,'two_builds_equal':True},sort_keys=True))
if __name__=='__main__':main()
