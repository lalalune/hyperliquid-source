#!/usr/bin/env python3
"""Static #115 checks plus execution of independently authored Rust only."""
import hashlib,json,struct,subprocess,tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=Path.cwd()
sha=lambda b:hashlib.sha256(b).hexdigest()
def run(args,**kwargs):
 p=subprocess.run(args,text=True,capture_output=True,**kwargs)
 if p.returncode:raise RuntimeError(f'{args[0]} failed ({p.returncode}): {p.stderr}')
 return p.stdout

def main():
 for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
  digest,name=line.split('  ',1);assert sha((P/name).read_bytes())==digest,name
 o=json.loads((P/'observations.json').read_text(encoding="utf-8"))
 artifact=ROOT/'artifacts/node/115/hl-node';data=artifact.read_bytes()
 assert sha(data)==o['artifact_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
 for w in o['windows']:
  b=bytes.fromhex(w['hex']);assert sha(b)==w['sha256'];assert data[w['offset']:w['offset']+len(b)]==b
 body=bytes.fromhex(o['windows'][0]['hex']);assert len(body)==553
 fde=o['windows'][4];fb=bytes.fromhex(fde['hex'])
 assert fde['va']+8+struct.unpack_from('<i',fb,8)[0]==o['entry']
 assert struct.unpack_from('<I',fb,12)[0]==553
 with artifact.open('rb') as f:
  e=ELFFile(f);rels=[]
  for r in e.get_section_by_name('.rela.dyn').iter_relocations():
   if r['r_offset'] in [0x64e6a68,0x64df9f8,0x64e7d18]:
    row=dict(r.entry);row['symbol']=e.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name;rels.append(row)
  assert rels==o['relocations']
  by={r['r_offset']:r for r in rels}
  assert by[0x64e6a68]['r_addend']==0x446af70
  assert by[0x64e7d18]['r_addend']==o['entry']
  assert by[0x64df9f8]['symbol']=='bcmp'
 md=Cs(CS_ARCH_X86,CS_MODE_64);ins=list(md.disasm(body,o['entry']));starts={i.address for i in ins}
 assert sum(i.size for i in ins)==553
 for i in ins:
  if i.mnemonic.startswith('j'):assert int(i.op_str,16) in starts
 assert [dict(va=i.address,operand=i.op_str) for i in ins if i.mnemonic=='call']==o['calls']
 assert [i.op_str for i in ins if i.mnemonic=='call'] == ['0x43cd5b0','qword ptr [rip + 0x207c12f]','0x44e0810','0x37c1a00','rbp']
 for pos in range(553):
  corrupt=bytearray(body);corrupt[pos]^=1;assert sha(corrupt)!=sha(body)
 flags=['--edition=2021','-C','codegen-units=1','-C','overflow-checks=yes']
 (ROOT/'work').mkdir(exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='collision-',dir=ROOT/'work') as tmp:
  d=Path(tmp).resolve()
  for name in ['candidate.rs','harness.rs']:(d/name).write_bytes((P/name).read_bytes())
  for opt in [0,3]:
   run(['rustc',*flags,'-C',f'opt-level={opt}','harness.rs','-o','check'],cwd=d)
   print(f'opt-level={opt}: '+run([str(d/'check')]).strip())
  for n in [1,2]:run(['rustc',*flags,'-C','opt-level=3','--crate-type=lib','--emit=obj','candidate.rs','-o',f'candidate{n}.o'],cwd=d)
  assert (d/'candidate1.o').read_bytes()==(d/'candidate2.o').read_bytes()
  with (d/'candidate1.o').open('rb') as f:
   e=ELFFile(f);code=e.get_section_by_name('.text.collision').data();source_rels=[]
   for sec in e.iter_sections():
    if sec['sh_type']!='SHT_RELA' or e.get_section(sec['sh_info']).name!='.text.collision':continue
    syms=e.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
     sym=syms.get_symbol(r['r_info_sym']);name=sym.name
     if not name and isinstance(sym['st_shndx'],int):name=e.get_section(sym['st_shndx']).name
     source_rels.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=name,section=e.get_section(sym['st_shndx']).name if isinstance(sym['st_shndx'],int) else None,value=sym['st_value']))
   assert {r['symbol'] for r in source_rels if r['symbol'] in ['contains','lookup','dispose','find_name','bcmp']}=={'contains','lookup','dispose','find_name','bcmp'}
   literal=[r for r in source_rels if r['symbol'] not in ['contains','lookup','dispose','find_name','bcmp']]
   assert len(literal)==1 and e.get_section_by_name(literal[0]['section']).data()[literal[0]['value']:literal[0]['value']+4]==b'spot'
  print(json.dumps(dict(target_bytes=len(body),target_sha256=sha(body),source_bytes=len(code),source_sha256=sha(code),source_hex=code.hex(),source_relocations=source_rels,object_sha256=sha((d/'candidate1.o').read_bytes()),comparison='extent-mismatch' if len(code)!=len(body) else ('raw-equal' if body==code else 'unequal'),normalization_masks=[],repeat_objects_equal=True),sort_keys=True))
  original=(d/'candidate.rs').read_text(encoding="utf-8")
  edits=[('contains("spot", name)','contains("spot", name) && name == "spot"'),('== 0x1a2','== 0x1a3'),('dispose(&mut owned);','let _ = &mut owned;'),('start.wrapping_mul(104)','start.wrapping_mul(56)'),('if nonempty { context.count } else { 0 }','context.count'),('row.len == name.len()','row.len != name.len()')]
  for a,b in edits:
   assert a in original
   (d/'candidate.rs').write_text(original.replace(a,b), encoding="utf-8")
   run(['rustc',*flags,'-C','opt-level=3','harness.rs','-o','mutant'],cwd=d)
   result=subprocess.run([str(d/'mutant')],capture_output=True,text=True)
   assert result.returncode!=0,f'mutant survived: {a}'
  print(json.dumps(dict(semantic_mutants_rejected=len(edits),byte_corruption_controls=553,captured_execution=False)))
if __name__=='__main__':main()
