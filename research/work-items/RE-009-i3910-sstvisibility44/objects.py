"""Harvest complete public GCC function inputs. Does not read the target."""
from pathlib import Path
from hashlib import sha256
from elftools.elf.elffile import ELFFile
import sys,json

base=Path(sys.argv[1])
source=json.loads(Path(__file__).with_name('sections.json').read_bytes())
seen={}
for name in sorted(set(u for u,s in source.values())):
    path=base/(name+'.o')
    with path.open('rb') as stream:
        elf=ELFFile(stream)
        if elf['e_type']!='ET_REL' or elf['e_machine']!='EM_X86_64':
            raise ValueError(name)
        syms=elf.get_section_by_name('.symtab')
        for va,(unit,symbol) in source.items():
            if name!=unit:continue
            section=elf.get_section_by_name('.text.'+symbol)
            if not section or section['sh_flags']&6!=6:
                raise ValueError(symbol)
            relocs=elf.get_section_by_name('.rela'+section.name)
            fields=[]
            for r in relocs.iter_relocations() if relocs else ():
                dep=syms.get_symbol(r['r_info_sym'])
                target=dep.name or elf.get_section(dep['st_shndx']).name
                fields.append([r['r_offset'],r['r_info_type'],target,r['r_addend']])
            seen[va]=dict(unit=unit,symbol=symbol,sha256=sha256(section.data()).hexdigest(),
                          size=len(section.data()),fields=fields,raw=section.data().hex())
print(json.dumps(seen,sort_keys=True,indent=1))
