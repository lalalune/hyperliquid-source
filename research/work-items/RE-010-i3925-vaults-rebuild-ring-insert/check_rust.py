#!/usr/bin/env python3
"""Build authored Rust only; never execute captured code."""
import hashlib, json, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]; HERE=Path(__file__).resolve().parent
WORK=ROOT/'work/worker30/followup/ring-builds'; WORK.mkdir(parents=True,exist_ok=True)
SOURCE=ROOT/'src/node115-vault-redistribution/ring.rs'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.run(args,cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
version=run(['rustc','--version','--verbose']); assert version.returncode==0
assert 'release: 1.95.0\n' in version.stdout
objects=[]
flags=['--crate-name','vault_ring','--crate-type=lib','--edition=2021','--emit=obj','-C','opt-level=3','-C','codegen-units=1']
for n in range(2):
    output=WORK/f'ring-{n}.o'
    result=run(['rustc',str(SOURCE.relative_to(ROOT)),*flags,'-o',str(output)])
    assert result.returncode==0,result.stdout
    objects.append(output.read_bytes())
assert objects[0]==objects[1]
with (WORK/'ring-0.o').open('rb') as f:
    elf=ELFFile(f); symbols=elf.get_section_by_name('.symtab')
    sym=[s for s in symbols.iter_symbols() if 'insert_spare' in s.name and s['st_info']['type']=='STT_FUNC']; assert len(sym)==1
    sym=sym[0]; sec=elf.get_section(sym['st_shndx']); body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    relocs=[]
    for rel in elf.iter_sections():
        if rel['sh_type']=='SHT_RELA' and rel['sh_info']==sym['st_shndx']:
            table=elf.get_section(rel['sh_link'])
            for r in rel.iter_relocations():
                relocs.append({'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':table.get_symbol(r['r_info_sym']).name, 'symbol_value':table.get_symbol(r['r_info_sym'])['st_value'], 'section':str(table.get_symbol(r['r_info_sym'])['st_shndx'])})
source=SOURCE.read_text()
test=(ROOT/'src/node115-vault-redistribution/tests/ring_insert.rs').read_text().replace('#[path = "../ring.rs"]', '#[path = "ring.rs"]')
mutations={
 'tie_to_suffix':('if *len - index < index {','if *len - index <= index {'),
 'suffix_forward':('(index..*len).rev()','index..*len'),
 'omit_padding_byte':('slots[inserted] = row;','slots[inserted][..31].copy_from_slice(&row[..31]);'),
}
controls={}
for name,(old,new) in mutations.items():
    assert source.count(old)==1
    path=WORK/name; path.mkdir(exist_ok=True)
    (path/'ring.rs').write_text(source.replace(old,new)); (path/'test.rs').write_text(test)
    build=run(['rustc','--edition=2021','--test',str(path/'test.rs'),'-o',str(path/'test')]); assert build.returncode==0,build.stdout
    check=run([str(path/'test')]); (path/'result.log').write_text(check.stdout)
    assert check.returncode!=0 and 'every_small_ring_matches_snapshot_insertion_and_physical_writes ... FAILED' in check.stdout,check.stdout
    controls[name]={'exit':check.returncode,'failed_test':'every_small_ring_matches_snapshot_insertion_and_physical_writes'}
result={'rustc':version.stdout,'flags':flags,'source_sha256':sha(SOURCE.read_bytes()),'object_sha256':sha(objects[0]),'two_builds_equal':True,'compiler_body_size':len(body),'compiler_body_sha256':sha(body),'native_insert_body_size':254,'comparison':'unequal extent; no aligned comparison, masks, or identity credit','compiler_relocations':relocs,'mutation_controls':controls}
encoded=json.dumps(result,indent=2)+'\n'
if '--write' in sys.argv:
    (HERE/'compiler.json').write_text(encoded)
    (HERE/'compiler-object.bin').write_bytes(objects[0])
else:
    assert (HERE/'compiler.json').read_text()==encoded
    assert (HERE/'compiler-object.bin').read_bytes()==objects[0]
print(encoded)
