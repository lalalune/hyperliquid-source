"""Extract only the three post-ThinLTO functions, their CFI and source data."""
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def extract(elf, result):
    symbols = elf.get_section_by_name('.symtab')
    eh = elf.get_section_by_name('.eh_frame')
    for sym in symbols.iter_symbols():
        if not sym['st_size']:
            continue
        for tag in ('Engine5126finish', 'Engine5126update', 'VerificationKey6verify17', 'consts4H512'):
            if tag in sym.name:
                break
        else:
            continue
        sec = elf.get_section(sym['st_shndx'])
        assert tag not in result and len(sec.data()) == sym['st_size']
        entry = result[tag] = dict(symbol=sym.name, body=sec.data().hex())
        if tag == 'consts4H512':
            continue
        fields = entry['fields'] = []
        for r in elf.get_section_by_name('.rela' + sec.name).iter_relocations():
            other = symbols.get_symbol(r['r_info_sym'])
            fields.append([r['r_offset'], r['r_info_type'], r['r_addend'], other.name])
            if r['r_info_type'] != 2:
                continue
            loc = elf.get_section(other['st_shndx'])
            ptr, = elf.get_section_by_name('.rela' + loc.name).iter_relocations()
            assert (ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 1, 0)
            file = symbols.get_symbol(ptr['r_info_sym'])
            path = elf.get_section(file['st_shndx']).data()
            size, line, col = struct.unpack('<8xQII', loc.data())
            start = file["st_value"]
            assert file["st_size"] == size + 1 and path[start + size] == 0
            path = path[start:start + size]
            assert len(path) == size and b'/sha-vendor/' in path
            result['locations'][other.name] = [file.name, path.split(b'/sha-vendor/')[-1].decode(), line, col]
        off, = [r['r_offset'] for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
                if symbols.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx']
                and r['r_info_type'] == 2 and r['r_addend'] == 0]
        frame = eh.data()
        assert struct.unpack_from('<I', frame, off-4)[0] == off-4
        size = struct.unpack_from('<I', frame, off-8)[0] + 4
        entry.update(cie=frame[:24].hex(), fde=frame[off-8:off-8+size].hex(), pc32=off)


result = {'locations': {}}
for family in ('sha2', 'ed25519_consensus'):
    for obj in sorted(Path(sys.argv[1]).glob(f'edh-*.{family}-*.rcgu.o.rcgu.o')):
        with obj.open('rb') as f:
            extract(ELFFile(f), result)
assert len(result) == 5 and len(result['locations']) == 6
print(json.dumps(result, indent=1, sort_keys=True))
