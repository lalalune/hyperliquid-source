"""Read the FDEs and LSDA links of the two startup functions."""
from io import BytesIO
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

from walk import require


def unwind(section, offset, length, va=None):
    # Parse only the referenced record and its CIE. For ET_REL use the
    # unplaced encoded PC solely as the origin for relative rule offsets.
    data = section.data()
    reader = CallFrameInfo(BytesIO(data), len(data), section['sh_addr'],
                           DWARFStructs(True, 32, 8), for_eh_frame=True)
    frame = reader._parse_entry_at(offset)
    start = frame['initial_location']
    require(isinstance(frame, FDE) and frame['address_range'] == length
            and (va is None or start == va), 'FDE bounds')
    rules = []
    for row in frame.get_decoded().table:
        cfa = row['cfa']
        require(cfa.expr is None, 'unexpected CFA expression')
        regs = sorted((k, v.type, v.arg) for k, v in row.items() if isinstance(k, int))
        rules.append((row['pc'] - start, (cfa.reg, cfa.offset, regs)))
    require(rules[0][0] == 0 and rules[-1][0] < length, 'CFI range')
    return dict(offset=offset, raw=data[offset:offset+4+frame['length']].hex(), rules=rules)


def compare_rules(left, right, pairs):
    def rule(table, pc):
        return next(value for pos, value in reversed(table['rules']) if pos <= pc)

    for x, y in pairs:
        require(rule(left, x) == rule(right, y), f'CFI {x:#x}/{y:#x}')


def objects(folder, functions):
    for path in sorted((folder / 'target/release/deps').glob('hl-*node*.rcgu.o')):
        elf = ELFFile(BytesIO(path.read_bytes()))
        require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'object')
        tab = elf.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or sym['st_shndx'] == 'SHN_UNDEF':
                continue
            for key, (_, _, pattern) in functions.items():
                if pattern not in sym.name:
                    continue
                n = sym['st_shndx']
                text = elf.get_section(n)
                require(text.name == '.text.' + sym.name and sym['st_value'] == 0
                        and sym['st_size'] == text.data_size, 'function symbol')
                lsda = elf.get_section_index('.gcc_except_table.' + sym.name)
                require(lsda is not None, 'missing object LSDA')
                links = {}
                for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
                    target = tab.get_symbol(r['r_info_sym'])
                    dest = target['st_shndx']
                    if dest in (n, lsda):
                        require(dest not in links and r['r_info_type'] == 2
                                and r['r_addend'] == target['st_value'] == 0, 'FDE relocation')
                        links[dest] = r['r_offset']
                pos = links[n] - 8
                require(links[lsda] == pos + 17, 'LSDA relocation')
                frame = unwind(elf.get_section_by_name('.eh_frame'), pos, text.data_size)
                yield key, text.data(), elf.get_section(lsda).data(), frame
