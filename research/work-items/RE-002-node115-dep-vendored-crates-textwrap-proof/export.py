"""Extract build inputs for offline replay from saved ThinLTO ET_REL objects."""
import json
import sys
from pathlib import Path
from struct import unpack

from elftools.elf.elffile import ELFFile


def obj(pattern):
    path, = sorted(Path(sys.argv[1]).glob('w5*.' + pattern + '*.rcgu.o.rcgu.o'))
    elf = ELFFile(path.open('rb'))
    assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
    return elf


def fields(elf, section):
    symtab = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela' + section.name).iter_relocations():
        sym = symtab.get_symbol(r['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name
        yield [r['r_offset'], r['r_info_type'], r['r_addend'], name]


def code(elf, fragment):
    s, = (s for s in elf.iter_sections() if s.name.startswith('.text.') and fragment in s.name)
    return dict(symbol=s.name[6:], code=s.data().hex(), reloc=list(fields(elf, s)))


def locations(elf):
    for s in elf.iter_sections():
        if not s.name.startswith('.data.rel.ro.'):
            continue
        ptr, size, line, col = unpack('<QQII', s.data())
        (off, typ, add, name), = fields(elf, s)
        assert (off, typ, ptr) == (0, 1, 0)
        rel = next(elf.get_section_by_name(".rela" + s.name).iter_relocations())
        sym = elf.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
        pos = sym["st_value"] + add
        path = elf.get_section(sym["st_shndx"]).data()[pos:pos+size].decode()
        for prefix, mapped in [('library/core/', 'library/core/'),
                               ('textwrap-0.11.0/', 'z_vendor/textwrap/'),
                               ('unicode-width-0.1.13/', 'z_vendor/unicode-width/'),
                               ('clap-2.34.0/', 'z_vendor/clap/')]:
            if prefix in path:
                yield [s.name, mapped + path.split(prefix)[-1], line, col]
                break
        else:
            raise ValueError('unexpected crate path')


clap = obj('clap-*cgu.05')
tables = {}
for pattern in ['core-*cgu.0', 'unicode_width-*cgu.0']:
    elf = obj(pattern)
    for sym in elf.get_section_by_name('.symtab').iter_symbols():
        if ('WHITESPACE_MAP' in sym.name or 'charwidth8TABLES_' in sym.name) and sym['st_size']:
            data = elf.get_section(sym['st_shndx']).data()
            assert len(data) == sym['st_size'] and sym['st_value'] == 0
            tables[sym.name] = data.hex()
assert len(tables) == 4
print(json.dumps(dict(fill=code(clap, '4fill17'), split=code(obj('textwrap-*cgu.1'), '5split17'),
                      locations=list(locations(clap)), tables=tables), indent=1, sort_keys=True))
