#!/usr/bin/env python3
# MIT. Static-only full-function linker comparison. No required arguments.
import hashlib,io,json,os,struct,subprocess,tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
import capstone
from arithmetic import checks
P=Path(__file__).resolve().parent;ROOT=P.parents[2]
START=0x3c1a250;SIZE=411;GOT=0x64e4ea8
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha=lambda b:hashlib.sha256(b).hexdigest()
BINDINGS=[(54,4,0x4717440,'user hash'),(119,4,0x3ee6280,'user lookup'),(193,4,0x4717c50,'user default'),(216,4,0x3cd7aa0,'primary token entry'),(224,4,0x3f14bc0,'primary token default'),(266,4,0x3cd5840,'secondary user entry'),(274,4,0x3f171d0,'secondary user default'),(293,4,0x3cd0da0,'secondary token entry'),(301,4,0x3f14f20,'secondary token default'),(337,2,0x6487460,'primary overflow Location'),(348,9,0x4524e40,'primary overflow logger'),(377,2,0x6487460,'secondary overflow Location'),(388,9,0x4524e40,'secondary overflow logger')]

def run(args,**kwargs):
 p=subprocess.run(args,check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kwargs)
 return p.stdout

def read(e,a,n):
 for s in e.iter_sections():
  if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
   return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
 raise AssertionError(hex(a))

def extract(data):
 e=ELFFile(io.BytesIO(data))
 rel=next(s for s in e.iter_sections() if s.name.startswith('.rela.text.') and 'credit_fee_secondary' in s.name)
 sy=e.get_section(rel['sh_link']);sec=e.get_section(rel['sh_info'])
 fn=next(s for s in sy.iter_symbols() if s['st_shndx']==rel['sh_info'] and s['st_info']['type']=='STT_FUNC')
 assert fn['st_value']==0 and fn['st_size']==SIZE and len(sec.data())==SIZE
 rr=list(rel.iter_relocations());assert len(rr)==13
 records=[]
 for r,(off,kind,addr,role) in zip(rr,BINDINGS):
  assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(off,kind,-4)
  sym=sy.get_symbol(r['r_info_sym'])
  # Anonymous Location section suffix varies with source path; it is NOT a link premise.
  symbol=sym.name or ('section:'+e.get_section(sym['st_shndx']).name)
  if kind==2:symbol='compiler Location section (path-dependent anonymous name)'
  records.append(dict(offset=off,kind=kind,addend=-4,symbol=symbol,original_type=sym['st_info']['type'],original_binding=sym['st_info']['bind'],original_value=sym['st_value'],original_size=sym['st_size'],bound_address=addr,role=role))
 return e,rel,sy,sec,fn,rr,records

def link(data,out,changes=None,got=GOT):
 e,rel,sy,sec,fn,rr,records=extract(data);bound=bytearray(data);changes=changes or {}
 edits=[]; edited=set()
 for r,rec in zip(rr,records):
  # Externalize only boundary-symbol metadata; preserve every text and relocation byte.
  # SHN_ABS substitutes the observed address for the opaque helper/data definition.
  off=sy['sh_offset']+24*r['r_info_sym']+6
  old=bytes(bound[off:off+18]);v=changes.get(rec['offset'],rec['bound_address'])
  same=[x for x,y in zip(rr,records) if x['r_info_sym']==r['r_info_sym']]
  v=next((changes[x['r_offset']] for x in same if x['r_offset'] in changes),v)
  if off in edited:continue
  edited.add(off)
  struct.pack_into('<HQQ',bound,off,0xfff1,v,0)
  edits.append((off,old))
 restored=bytearray(bound)
 for off,old in edits:restored[off:off+18]=old
 assert bytes(restored)==data
 be=ELFFile(io.BytesIO(bound))
 assert be.get_section_by_name(sec.name).data()==sec.data()
 assert be.get_section_by_name(rel.name).data()==rel.data()
 obj=out.with_suffix('.o');obj.write_bytes(bound)
 script=out.with_suffix('.ld')
 script.write_text(f'SECTIONS {{ .text {START:#x} : {{ *({sec.name}) }} .got {got:#x} : {{ *(.got) }} .got.plt : {{ *(.got.plt) }} /DISCARD/ : {{ *(*) }} }}\n', encoding="utf-8")
 run(['ld','--no-relax','--gc-sections','-e',fn.name,'-T',str(script),str(obj),'-o',str(out)])
 le=ELFFile(io.BytesIO(out.read_bytes()));body=le.get_section_by_name('.text')
 assert body['sh_addr']==START and body['sh_size']==SIZE
 assert not any(s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_size'] for s in le.iter_sections())
 g=le.get_section_by_name('.got');assert g['sh_addr']==got and g['sh_size']==8
 assert struct.unpack('<Q',g.data())[0]==changes.get(348,changes.get(388,0x4524e40))
 return body.data(),g.data(),records

def main():
 lines=(P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines();assert lines
 for line in lines:
  h,name=line.split(maxsplit=1);assert sha((P/name.lstrip('*')).read_bytes())==h,name
 for row in json.loads((P/'source-provenance.json').read_text(encoding="utf-8")):
  assert sha((P/row['path']).read_bytes())==row['sha256']
 focused=json.loads((P/'focused.json').read_text(encoding="utf-8"))
 b=Path(os.environ.get('NODE115_ELF',str(ROOT/'artifacts/node/115/hl-node'))).read_bytes()
 assert sha(b)==focused['target_sha256']==SHA
 e=ELFFile(io.BytesIO(b))
 for c in focused['chunks']+focused['fde']:assert read(e,c['va'],len(bytes.fromhex(c['hex']))).hex()==c['hex']
 f,c=focused['fde'];fb=bytes.fromhex(f['hex']);cb=bytes.fromhex(c['hex'])
 assert cb[8:17].hex()=='017a5200017810011b'
 assert f['va']+4-struct.unpack_from('<I',fb,4)[0]==c['va']
 assert f['va']+8+struct.unpack_from('<i',fb,8)[0]==START and struct.unpack_from('<I',fb,12)[0]==SIZE
 assert struct.unpack_from('<I',fb)[0]+4==len(fb)
 for edge in focused['callers']:
  raw=bytes.fromhex(edge['hex']);assert raw[0]==0xe8 and edge['va']+5+struct.unpack_from('<i',raw,1)[0]==START
 got_rels=[]
 for s in e.iter_sections():
  if s['sh_type']=='SHT_RELA':
   for off,info,add in struct.iter_unpack('<QQq',s.data()):
    if off in (GOT,0x6487460):got_rels.append(dict(va=off,info=info,addend=add))
 assert got_rels==focused['dynamic_relocations']
 assert next(r for r in got_rels if r['va']==GOT)==dict(va=GOT,info=8,addend=0x4524e40)
 original=read(e,START,SIZE)
 prior=focused['coordinator_prior_comparison'];pb=bytes.fromhex(prior['body_hex'])
 assert len(pb)==SIZE and sha(pb)==prior['record']['source_body_sha256']
 assert sum(a==b for a,b in zip(pb,original))==prior['record']['raw_equal_after']==377
 # Every target relocation operand is decoded independently of compiler metadata.
 for off,kind,addr,role in BINDINGS:
  destination=START+off+4+struct.unpack_from('<i',original,off)[0]
  assert destination==(GOT if kind==9 else addr),(role,destination)
 work=Path.cwd()/'work';work.mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='secondary-credit-link-',dir=work) as t:
  td=Path(t).resolve();builds=[]
  for n in range(2):
   env={**os.environ,'CARGO_BUILD_JOBS':'2','CARGO_TARGET_DIR':str(td/f'build{n}')}
   run(['cargo','+1.95.0','rustc','--manifest-path',str(P/'harness/Cargo.toml'),'--release','--offline','--locked','-p','fees_credit','--','--emit=obj','-C','relocation-model=pie'],env=env)
   obj=next((td/f'build{n}/release/deps').glob('fees_credit-*.o')).read_bytes()
   oe,rel,sy,sec,fn,rr,recs=extract(obj)
   linked,got,recs=link(obj,td/f'linked{n}.elf')
   builds.append((sec.data(),linked,got,recs))
  assert builds[0]==builds[1]
  raw,linked,got,recs=builds[0]
  assert linked==original
  assert sha(raw)==focused['prior_comparison']['source_body_sha256']
  controls=[]
  # Fail closed on each relocation's offset, type and addend independently.
  _,rsec,_,_,_,_,_=extract(obj)
  for index in range(13):
   for field,width in [(0,8),(8,4),(16,8)]:
    bad=bytearray(obj);bad[rsec['sh_offset']+index*24+field]^=1
    try:extract(bytes(bad))
    except (AssertionError,IndexError,KeyError):pass
    else:raise AssertionError(('accepted relocation corruption',index,field))
  for off,kind,addr,role in BINDINGS:
   bad,bg,_=link(obj,td/f'wrong{off}.elf',{off:addr+1})
   # A wrong GOT contents binding intentionally survives text-only identity.
   if kind==9:assert bad==original and bg!=got
   else:assert bad!=original
   assert (bad,bg)!=(original,got)
   controls.append(dict(name=role,offset=off,text_equal=bad==original,got_equal=bg==got))
  bad,bg,_=link(obj,td/'wrong-slot.elf',got=GOT+8);assert bad!=original
  for i in range(SIZE):
   bad=bytearray(linked);bad[i]^=1;assert bad!=original
  assert linked[:-1]!=original and linked+b'\x90'!=original
  arithmetic=checks(original);assert checks(linked)==arithmetic
  mutations=[(238,0x73),(314,0x73),(337,0),(377,0),(348,0),(388,0)]
  rejected=[]
  for off,val in mutations:
   bad=bytearray(original);assert bad[off]!=val;bad[off]=val
   try:checks(bad)
   except (AssertionError,KeyError,IndexError):rejected.append(off)
   else:raise AssertionError(('surviving arithmetic control',off))
  result=dict(target_sha256=SHA,start=START,end=START+SIZE,raw_compiler_sha256=sha(raw),raw_compiler_hex=raw.hex(),raw_difference_offsets=[i for i,(a,b) in enumerate(zip(raw,original)) if a!=b],raw_equal_bytes=sum(a==b for a,b in zip(raw,original)),linked_sha256=sha(linked),linked_raw_equal_bytes=SIZE,mask_bytes=0,got_hex=got.hex(),relocations=recs,arithmetic=arithmetic,arithmetic_corruptions=rejected,link_corruptions=controls,wrong_got_address_rejected=True,byte_controls=SIZE,extent_controls=2,double_build_equal=True,relocation_metadata_controls=39,compiler=run(['rustc','+1.95.0','--version']).strip(),linker=run(['ld','--version']).splitlines()[0])
  archived=P/'comparison.json'
  assert result==json.loads(archived.read_text(encoding="utf-8"))
  print(json.dumps(result,indent=2))
if __name__=='__main__':main()
