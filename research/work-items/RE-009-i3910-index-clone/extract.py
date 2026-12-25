"""Export the clone and two disjoint witnesses from the same retained Rust object."""
from pathlib import Path
import hashlib
import json
import struct
import sys

CLONE = 'ArchiveIndex$u20$as$u20$core..clone..Clone$GT$5clone'
READERS = 'projection7readers17h'
DROP = 'drop_in_place$LT$archive_index_clone..index..table..Table$GT$'
HERE = Path(__file__).resolve().parent


def require(test, explanation):
    if not test:
        raise ValueError(explanation)


def one(values):
    result, = values
    return result


def word(data, pos):
    return struct.unpack_from('<i', data, pos)[0]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fields(elf, section):
    refs = elf.get_section_by_name('.rela' + section.name)
    table = elf.get_section(refs['sh_link'])
    result = []
    for rel in refs.iter_relocations():
        symbol = table.get_symbol(rel['r_info_sym'])
        name = symbol.name or elf.get_section(symbol['st_shndx']).name
        result.append([rel['r_offset'], rel['r_info_type'], rel['r_addend'], name])
    return sorted(result)


def frame(eh, offset):
    return eh[offset:offset + 4 + word(eh, offset)]


def extract(deps):
    from elftools.elf.elffile import ELFFile

    objects = {}
    for path in sorted(deps.glob('archive_index_clone-*.rcgu.o')):
        with path.open('rb') as f:
            elf = ELFFile(f)
            hits = [(key, symbol) for symbol in elf.get_section_by_name('.symtab').iter_symbols()
                    if symbol['st_info']['type'] == 'STT_FUNC'
                    for key, pattern in [('clone', CLONE), ('readers', READERS), ('drop', DROP)]
                    if pattern in symbol.name and symbol['st_size']]
            if not hits:
                continue
            eh = elf.get_section_by_name('.eh_frame')
            refs = {off: value for off, *value in fields(elf, eh)}
            for key, symbol in hits:
                sec = elf.get_section(symbol['st_shndx'])
                require(sec.name == '.text.' + symbol.name and symbol['st_value'] == 0
                        and sec.data_size == symbol['st_size'], 'partial STT_FUNC')
                raw = sec.data()
                rels = fields(elf, sec)
                start = one(i - 8 for i, r in refs.items() if r == [2, 0, sec.name])
                fde = frame(eh.data(), start)
                at = start + 4 - word(fde, 4)
                cie = frame(eh.data(), at)
                require(word(fde, 12) == len(raw) and key not in objects, 'extent or duplicate')
                out = dict(symbol=symbol.name, sha256=digest(raw), fields=rels,
                           cie=cie.hex(), fde=fde.hex())
                if key != 'clone':
                    out['raw'] = raw.hex()
                if key != 'drop':
                    ls = elf.get_section_by_name('.gcc_except_table.' + symbol.name)
                    require(refs[start + 17] == [2, 0, ls.name] and
                            refs[at + 19] == [2, 0, 'DW.ref.rust_eh_personality']
                            and elf.get_section_by_name('.rela' + ls.name) is None,
                            'FDE/CIE/LSDA relocations')
                    out['lsda'] = ls.data().hex()
                objects[key] = out
                print(key, len(raw), digest(raw), 'fields', len(rels), 'CIE', len(cie),
                      'FDE', len(fde), 'LSDA', len(out.get('lsda', '')) // 2)
    require(set(objects) == {'clone', 'readers', 'drop'}, 'missing definitions')
    return objects


if __name__ == '__main__':
    out = extract(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(out, sort_keys=True, indent=2) + '\n')
