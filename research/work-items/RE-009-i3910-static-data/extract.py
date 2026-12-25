"""Select the two writable Rust symbols by name and follow their ET_REL relocations."""
import hashlib
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def one(items):
    hit, = items
    return hit


def relocations(elf, index):
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection) or section['sh_info'] != index:
            continue
        symbols = elf.get_section(section['sh_link'])
        for r in section.iter_relocations():
            sym = symbols.get_symbol(r['r_info_sym'])
            k = sym['st_shndx']
            name = sym.name or elf.get_section(k).name
            yield r['r_offset'], r['r_info_type'], r['r_addend'], name, k


def collect(directory):
    found = {}
    files = sorted(Path(directory).glob('cells.cells.*.rcgu.o'))
    require(len(files) == 4, 'expected all four ThinLTO units')
    for path in files:
        elf = ELFFile(BytesIO(path.read_bytes()))
        require(elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_REL', 'ELF identity')
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if symbol['st_shndx'] == 'SHN_UNDEF':
                continue
            name = symbol.name
            if name == 'write_slot':
                edges = list(relocations(elf, symbol['st_shndx']))
                require(any('LowerHex' in n for _, _, _, n, _ in edges), 'slot formatter')
                o, kind, add, _, k = one(e for e in edges if e[3].startswith('.rodata.'))
                require((kind, add) == (2, -4), 'format reference')
                template = elf.get_section(k)
                require(not list(relocations(elf, k)), 'format contains pointers')
                require('format' not in found, 'duplicate formatter')
                found['format'] = dict(operand=o, kind=kind, addend=add, raw=template.data().hex())
                continue
            key = next((label for label in ('ARGUMENTS', 'PROGRAM') if label in name), None)
            if key is None or symbol['st_info']['type'] != 'STT_OBJECT':
                continue
            k = symbol['st_shndx']
            s = elf.get_section(k)
            require(name.startswith('_ZN5cells') and s.name.startswith('.data.'), 'static identity')
            require((symbol['st_value'], symbol['st_size'], s.data_size) == (0, 32, 32), 'cell extent')
            o, kind, add, dest, code = one(relocations(elf, k))
            require((o, kind, add) == (0, 1, 0), 'expected R_X86_64_64 on first word')
            fn = elf.get_section(code)
            require(dest == fn.name and dest.startswith('.text.'), 'initializer section')
            require(('7program4name' if key == 'PROGRAM' else 'FnOnce9call_once') in dest, 'initializer role')
            edges = list(relocations(elf, code))
            require(key not in found, 'duplicate cell')
            if key == 'PROGRAM':
                markers = ('11current_exe', 'drop_in_place$LT$std..io..error..Error', 'Components',
                           '9from_utf8', '_rjem_sdallocx', '12handle_error', '_rjem_malloc',
                           'memcpy', '_rjem_sdallocx', '_Unwind_Resume')
                require(len(edges) == len(markers), 'executable label calls')
                calls = []
                for (pc, typ, a, symbol_name, _), marker in zip(edges, markers):
                    require(marker in symbol_name, marker)
                    calls.append([pc, typ, a, marker])
            else:
                markers = ('3env7args_os', '3envNt', '12trim_matches', '6format12format_inner')
                calls = []
                for marker in markers:
                    pc, typ, a, _, _ = next(e for e in edges if marker in e[3])
                    calls.append([pc, typ, a, marker])
            found[key] = dict(raw=s.data().hex(), field=[o, kind, add], callback_size=fn.data_size,
                              callback_sha256=digest(fn.data()), calls=calls)
    require(set(found) == {'PROGRAM', 'ARGUMENTS', 'format'}, 'incomplete extraction')
    return found


if __name__ == '__main__':
    import json
    import sys
    print(json.dumps(collect(sys.argv[1]), indent=2, sort_keys=True))
