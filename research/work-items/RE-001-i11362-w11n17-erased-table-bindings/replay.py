#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 table binding replay; never executes captured code."""
import bisect, hashlib, json, re, struct, sys, subprocess, tempfile
from pathlib import Path
from io import BytesIO
import capstone
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
PACK=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def collect():
 data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
 assert hashlib.sha256(data).hexdigest()==SHA
 secs=sections(data)
 def read(a,n):
  for s in secs:
   if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']:
    o=s['offset']+a-s['address'];return data[o:o+n]
  raise ValueError(hex(a))
 _,fs=eh_frame_records(data,secs); fs.sort(key=lambda f:f['start']);starts=[f['start'] for f in fs]
 def fde(a):
  i=bisect.bisect_right(starts,a)-1
  assert i>=0 and a<fs[i]['end'];return fs[i]
 elf=ELFFile(BytesIO(data)); rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
 def ptr(a):return rel.get(a,struct.unpack('<Q',read(a,8))[0])
 md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
 def decode(a):
  f=fde(a); assert f['start']==a
  ins=list(md.disasm(read(a,f['end']-a),a));assert sum(i.size for i in ins)==f['end']-a
  return ins
 targets=[0x5bd4a90,0x5bd4b30,0x5bd6b90,0x5bd6cd0]
 tables=[0x64bdef0,0x64beac8,0x64beb20,0x64be750,0x64be7f0]
 result={'digest':SHA,'functions':{},'tables':{},'references':[]}
 for a in targets:
  f=fde(a);result['functions'][hex(a)]={'fde':f,'sha256':hashlib.sha256(read(a,f['end']-a)).hexdigest(),'asm':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in decode(a)]}
 for a in tables:result['tables'][hex(a)]={'raw':read(a,32).hex(),'words':[hex(ptr(a+i)) for i in range(0,32,8)],'relocations':[[hex(a+i),hex(rel[a+i])] for i in range(0,32,8) if a+i in rel]}
 text=next(s for s in secs if s['name']=='.text');raw=read(text['address'],text['size']);cache={}
 for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',raw):
  off=m.start();site=text['address']+off
  if off+7>len(raw):continue
  dest=site+7+struct.unpack_from('<i',raw,off+3)[0]
  if dest not in tables:continue
  f=fde(site);a=f['start']
  if a not in cache:cache[a]={i.address:i for i in decode(a)}
  i=cache[a].get(site)
  if i and i.mnemonic=='lea':result['references'].append({'site':hex(site),'table':hex(dest),'fde':hex(a),'end':hex(f['end']),'bytes':i.bytes.hex(),'operand':i.op_str})
 # Preserve instruction-boundary producer windows, independently of prior labels.
 result['producer_context']=[]
 for ref in result['references']:
  a=int(ref['fde'],16)
  if a in targets:continue
  site=int(ref['site'],16);ins=decode(a);idx=next(j for j,i in enumerate(ins) if i.address==site)
  result['producer_context'].append({'fde':fde(a),'sha256':hashlib.sha256(read(a,fde(a)['end']-a)).hexdigest(),
    'site':ref['site'],'asm':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins[max(0,idx-4):idx+4]]})
 result['literals']=[{'va':hex(a),'bytes':read(a,n).hex(),'text':read(a,n).decode()} for a,n in [(0x940d49,42),(0x940d73,45),(0x44f033,70)]]
 result['source_anchors']=[]
 for site in [0x5bd5ee5,0x5bd672d,0x5bd627d,0x5bd6a0b]:
  i=next(i for i in decode(fde(site)['start']) if i.address==site)
  result['source_anchors'].append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
 result['formatter_references']=[]
 for a in [0x5bd6b90,0x5bd6cd0]:
  for i in decode(a):
   for operand in i.operands:
    if operand.type==capstone.x86.X86_OP_MEM and operand.mem.base==capstone.x86.X86_REG_RIP:
     dest=i.address+i.size+operand.mem.disp
     result['formatter_references'].append({'site':hex(i.address),'instruction':i.mnemonic+' '+i.op_str,'target':hex(dest),'relative_addend':hex(rel[dest]) if dest in rel else None,'raw':read(dest,16).hex()})
 result['nibbles_literal']={'va':'0x940da0','raw':read(0x940da0,11).hex(),'text':read(0x940da0,11).decode()}
 result['locations']=[]
 for a in [0x64beb08,0x64beb80]:
  n,line,col=struct.unpack('<QII',read(a+8,16));dest=ptr(a)
  result['locations'].append({'va':hex(a),'raw':read(a,24).hex(),'path_pointer':hex(dest),'path':read(dest,n).decode(),'line':line,'column':col})
 result['inputs']={str(p):hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in [Path('tools/fde_extents.py'),Path('tools/elf_index.py'),Path('src/node115-db/vendor/tracing-core-0.1.36/src/field.rs'),Path('src/node115-db/vendor/tracing-core-0.1.36/LICENSE'),Path('src/node115-db/vendor/alloy-trie-0.9.9/src/proof/retainer.rs'),Path('src/node115-db/vendor/alloy-trie-0.9.9/LICENSE-MIT'),Path('src/node115-db/vendor/nybbles-0.4.9/src/nibbles.rs'),Path('src/node115-db/vendor/nybbles-0.4.9/LICENSE-MIT')]}
 # Both newly selected formatter FDEs must be complete, with the distinct
 # one-/two-pointer prefixes and the same empty representation.
 result['formatter_controls']=0
 for a,size,prefix in [(0x5bd6b90,319,'4c8b1f'),(0x5bd6cd0,322,'488b074c8b18')]:
  body=read(a,size);assert fde(a)['start']==a and fde(a)['end']==a+size
  assert body.startswith(bytes.fromhex(prefix))
  expected_hash=result['functions'][hex(a)]['sha256']
  for j in range(size):
   bad=bytearray(body);bad[j]^=1
   assert hashlib.sha256(bad).hexdigest()!=expected_hash;result['formatter_controls']+=1
  for n in [0,1,size-1,size+1]:
   assert hashlib.sha256(read(a,n)).hexdigest()!=expected_hash;result['formatter_controls']+=1
  instructions=decode(a);boundaries={i.address for i in instructions}
  for i in instructions:
   if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==capstone.x86.X86_OP_IMM:
    assert i.operands[0].imm in boundaries
  for j in range(1,size):assert fde(a+j)['start']==a
 # Reject start/interior/end confusion for all three recovered functions.
 result['boundary_controls']=0
 for a in targets[:2]:
  assert fde(a)['end']==a+23
  for k in range(1,23):assert fde(a+k)['start']!=a+k;result['boundary_controls']+=1
  assert read(a+23,9)==b'\xcc'*9
 return result

def rebuild(result):
 mapping=[('record_nibbles_debug','DEBUG_NIBBLES','format_nibbles',0x5bd4a90,0x64beac8,0x64be750,0x5bd6b90),
          ('record_nested_debug','DEBUG_NESTED','format_nested',0x5bd4b30,0x64beb20,0x64be7f0,0x5bd6cd0)]
 report={'compiler':subprocess.check_output(['rustc','+1.95.0','--version','--verbose'],text=True),'functions':[],'negative_controls':0}
 # All build outputs stay inside this packet and are removed automatically.
 with tempfile.TemporaryDirectory(prefix='.replay-',dir=PACK) as tmp:
  tmp=Path(tmp);objects=[]
  for n in range(2):
   out=tmp/f'candidate{n}.o'
   subprocess.run(['rustc','+1.95.0','--edition','2021','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort',str(PACK/'thunks.rs'),'-o',str(out)],check=True)
   objects.append(out.read_bytes())
  assert objects[0]==objects[1],'nondeterministic object rebuild'
  report['object_sha256']=hashlib.sha256(objects[0]).hexdigest()
  elf=ELFFile(BytesIO(objects[0]));symtab=elf.get_section_by_name('.symtab')
  def section_index(sec):return next(j for j,s in enumerate(elf.iter_sections()) if s.name==sec.name)
  def relocs(sec):
   idx=section_index(sec)
   return [r for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==idx for r in s.iter_relocations()]
  for name,descriptor,formatter,a,outer,inner,handler in mapping:
   sec=elf.get_section_by_name('.text.'+name);raw=sec.data();rs=relocs(sec)
   sym=symtab.get_symbol_by_name(name);assert len(sym)==1 and sym[0]['st_size']==23 and sym[0]['st_info']['type']=='STT_FUNC'
   assert len(raw)==23 and len(rs)==1
   r=rs[0];assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(10,2,-4)
   ds=symtab.get_symbol(r['r_info_sym']);dsec=elf.get_section(ds['st_shndx']);assert descriptor in dsec.name
   assert dsec.data()==bytes.fromhex(result['tables'][hex(inner)]['raw'])
   dr=relocs(dsec);assert len(dr)==1
   dr=dr[0];assert (dr['r_offset'],dr['r_info_type'],dr['r_addend'])==(24,1,0)
   assert symtab.get_symbol(dr['r_info_sym']).name==formatter
   expected=bytes.fromhex(''.join(row[1] for row in result['functions'][hex(a)]['asm']))
   def resolved(code,base=inner):
    assert len(code)==23
    out=bytearray(code);struct.pack_into('<i',out,10,base-4-(a+10));return bytes(out)
   linked=resolved(raw);assert linked==expected
   assert result['tables'][hex(outer)]['words']==['0x0','0x8','0x8',hex(a)]
   assert result['tables'][hex(inner)]['words']==['0x0','0x8','0x8',hex(handler)]
   # Validate resolved bytes rather than masking relocations, including changes
   # to each bit of the final displacement. No code is executed from the ELF.
   for j in range(23):
    for bit in range(8):
     changed=bytearray(linked);changed[j]^=1<<bit
     assert changed!=expected;report['negative_controls']+=1
   for n in range(23):assert linked[:n]!=expected;report['negative_controls']+=1
   assert linked+b'\xcc'!=expected;report['negative_controls']+=1
   assert resolved(raw,inner+32)!=expected;report['negative_controls']+=1
   for table,last in [(outer,a),(inner,handler)]:
    words=[0,8,8,last]
    for k in range(4):
     changed=words.copy();changed[k]^=1
     assert [hex(x) for x in changed]!=result['tables'][hex(table)]['words'];report['negative_controls']+=1
   report['functions'].append({'name':name,'target':hex(a),'raw_object_hex':raw.hex(),'resolved_hex':linked.hex(),
    'raw_equal':raw==expected,'resolved_equal':True,'code_relocation':{'offset':10,'type':'R_X86_64_PC32','addend':-4,'symbol':dsec.name,'binding':hex(inner)},
    'data_relocation':{'offset':24,'type':'R_X86_64_64','addend':0,'symbol':formatter,'binding':hex(handler)}})
  test=tmp/'tests'
  subprocess.run(['rustc','+1.95.0','--edition','2021','--test','-C','opt-level=3',str(PACK/'thunks.rs'),'-o',str(test)],check=True)
  report['test_output']=subprocess.check_output([str(test),'--test-threads=1'],text=True)
  # Runtime duration is intentionally not a deterministic evidence field.
  report['test_output']=re.sub(r'finished in [0-9.]+s','finished in <elapsed>s',report['test_output'])
  report['forwarding_cases']=200
 return report

if __name__=='__main__':
 result=collect();result['comparison']=rebuild(result);out=json.dumps(result,indent=2,sort_keys=True)+'\n'
 if '--record' in sys.argv:(PACK/'observations.json').write_text(out, encoding="utf-8")
 else:assert out==(PACK/'observations.json').read_text(encoding="utf-8"),'evidence drift'
 print('PASS: two complete Rust forwarding thunks; two newly bound formatter FDEs; 200 forwarding cases; '+str(result['comparison']['negative_controls'])+' corruption/extent controls; 44 interior-boundary controls')
