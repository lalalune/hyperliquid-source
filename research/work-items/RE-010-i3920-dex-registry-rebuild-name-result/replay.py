#!/usr/bin/env python3
"""Offline static target verification and independently authored Rust execution."""
import hashlib, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=Path.cwd()
O=json.loads((P/'observations.json').read_text(encoding="utf-8"))
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kw):
 return subprocess.run(args,check=True,text=True,capture_output=True,**kw).stdout

def main():
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
 target=ROOT/'artifacts/node/115/hl-node';data=target.read_bytes()
 assert sha(data)==O['artifact_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
 for w in O['windows']:
  b=bytes.fromhex(w['hex']);assert data[w['offset']:w['offset']+len(b)]==b
 body=bytes.fromhex(O['windows'][0]['hex'])
 md=Cs(CS_ARCH_X86,CS_MODE_64);ins=list(md.disasm(body,O['entry']))
 assert sum(i.size for i in ins)==199 and ins[-1].mnemonic=='ret'
 calls=[(i.address,i.op_str) for i in ins if i.mnemonic=='call']
 assert calls==[(0x2b955a2,'0x2cf1360')]
 table=bytes.fromhex(O['windows'][1]['hex'])
 dest=[0x6075a8+x for x in struct.unpack('<17i',table)]
 assert {n+1:x for n,x in enumerate(dest) if x!=0x2b95589}=={1:0x2b9557b,2:0x2b95511,12:0x2b95521,17:0x2b95546}
 names=[bytes.fromhex(w['hex']).decode() for w in O['windows'][5:9]]
 assert names==['Na','UserDisabled','ValidatorDisabled','m']
 assert bytes.fromhex(O['windows'][2]['hex'])==b'ValidatorDisable'
 assert bytes.fromhex(O['windows'][3]['hex'])==b'd'+bytes(15)
 with target.open('rb') as f:
  e=ELFFile(f)
  rel=[dict(r.entry) for r in e.get_section_by_name('.rela.dyn').iter_relocations() if 0x644cbe8<=r['r_offset']<0x644cc28]
  assert rel==O['pool_relocations'] and len(rel)==4
 fde=O['windows'][9];fb=bytes.fromhex(fde['hex'])
 assert fde['va']+8+struct.unpack_from('<i',fb,8)[0]==O['entry']
 assert struct.unpack_from('<I',fb,12)[0]==199
 # Static byte-integrity controls, explicitly not behavioral target execution.
 for i in range(len(body)):
  changed=bytearray(body);changed[i]^=1;assert sha(changed)!=sha(body)
 cases={'','x'*4096,'\0','é','ValidatorDisableé','ｍ'}
 for name in names:
  cases.update(name[:n] for n in range(len(name)+1))
  cases.update([name+'\0',name+'x',name.lower(),name.upper()])
  for i in range(len(name)):
   for c in range(128):cases.add(name[:i]+chr(c)+name[i+1:])
 for n in range(20):cases.add('x'*n)
 cases=sorted(cases);stdin=''.join(x.encode().hex()+'\n' for x in cases)
 def expected(x):
  if x in names:return f'ok {names.index(x)} 0'
  h=(1<<64)-1
  for b in x.encode():h=(((h<<7)|(h>>57))&((1<<64)-1))^b
  return f'err {h} 1'
 expect=[expected(x) for x in cases]
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='name-result-',dir=ROOT/'work') as tmp:
  d=Path(tmp);(d/'candidate.rs').write_bytes((P/'candidate.rs').read_bytes());(d/'harness.rs').write_bytes((P/'harness.rs').read_bytes())
  flags=['--edition=2021','-C','overflow-checks=yes','-C','codegen-units=1']
  for mode in ['0','3']:
   run(['rustc',*flags,'-C','opt-level='+mode,'harness.rs','-o','check'],cwd=d)
   actual=run([str(d.resolve()/'check')],input=stdin).splitlines();assert actual==expect
  for n in [1,2]:run(['rustc',*flags,'--crate-type=lib','-C','opt-level=3','--emit=obj','candidate.rs','-o',f'candidate{n}.o'],cwd=d)
  assert (d/'candidate1.o').read_bytes()==(d/'candidate2.o').read_bytes()
  with (d/'candidate1.o').open('rb') as f:
   e=ELFFile(f);s=e.get_section_by_name('.text.visit');code=s.data();rels=[]
   for sec in e.iter_sections():
    if sec['sh_type']!='SHT_RELA':continue
    symbols=e.get_section(sec['sh_link']);dst=e.get_section(sec['sh_info'])
    for r in sec.iter_relocations():
     sym=symbols.get_symbol(r['r_info_sym']);name=sym.name
     if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
     rels.append(dict(section=dst.name,offset=r['r_offset'],kind=r['r_info_type'],symbol=name,addend=r['r_addend']))
   textrels=[r for r in rels if r['section']=='.text.visit']
   assert len(textrels)==5 and sum(r['symbol']=='unknown_variant' for r in textrels)==1
   assert len([r for r in rels if r['section']=='.rodata.visit'])==17
   poolrows=[r for r in rels if r['section'].startswith('.data.rel.ro.')]
   assert len(poolrows)==4
   for row,name in zip(poolrows,names):
    sec=e.get_section_by_name(row['symbol']);assert sec.data()==name.encode()
   assert e.get_section_by_name('.rodata.cst16').data() == b'ValidatorDisable'+b'd'+bytes(15)
  print(json.dumps(dict(target_bytes=len(body),target_sha256=sha(body),source_bytes=len(code),source_sha256=sha(code),source_hex=code.hex(),object_sha256=sha((d/'candidate1.o').read_bytes()),comparison='extent-mismatch' if len(code)!=len(body) else 'unequal',normalization_masks=[],target_calls=calls,source_relocations=rels),sort_keys=True))
  original=(d/'candidate.rs').read_text(encoding="utf-8")
  mutants=[original.replace('"Na" =>','"na" =>'),original.replace('"UserDisabled" => Disabled::UserDisabled','"UserDisabled" => Disabled::ValidatorDisabled'),original.replace('unknown_variant(value, &NAMES)','unknown_variant("", &NAMES)'),original.replace('return Err(unsafe { unknown_variant(value, &NAMES) })','return Ok(Disabled::M)')]
  for m in mutants:
   (d/'candidate.rs').write_text(m, encoding="utf-8");run(['rustc',*flags,'-C','opt-level=3','harness.rs','-o','mutant'],cwd=d)
   assert run([str(d.resolve()/'mutant')],input=stdin).splitlines()!=expect
  print(json.dumps(dict(cases_per_profile=len(cases),profiles=['debug','release'],semantic_mutants_rejected=4,static_byte_corruptions_rejected=len(body),repeat_objects_equal=True,captured_execution=False)))
if __name__=='__main__':main()
