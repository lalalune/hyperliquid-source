"""Check both indirect path calls in the same objects that emitted the collector."""
from compare import c, literal, decode, require, symbol

NEXT, PARSE, UTF8 = 0x5cab560, 0x5c8e790, 0x16815e0
INDEX, PANIC = 0x64df570, 0x64df730
EDGES = {
    NEXT: [PARSE] * 6 + [0x64c42a8, INDEX, 0x948f0b, 0x64c42c0, PANIC, 0x64c4290,
                         INDEX, 0x64c42a8, INDEX, 0x64c42a8, INDEX, 0x64c4278, INDEX],
    PARSE: [0x64c3720, INDEX, 0x64c3708, INDEX],
    UTF8: [0x46ebe7],
}


def links(elf, section):
    rel = elf.get_section_by_name('.rela'+section.name)
    table = elf.get_section_by_name('.symtab')
    result = {}
    if rel:
        require(elf.get_section(rel['sh_info']).name == section.name, 'section link')
        for r in rel.iter_relocations():
            at = r['r_offset']
            require(at not in result, 'duplicate field')
            result[at] = (r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym']))
    return result


def data(m, elf, sym, dest):
    raw = literal(elf, sym)
    refs = links(elf, elf.get_section(sym['st_shndx']))
    if dest in (0x46ebe7, 0x948f0b):
        require(len(raw) == (256 if dest == 0x46ebe7 else 40) and not refs
                and raw == m.read(dest, len(raw)), 'width table or panic')
        return raw.hex()
    require(len(raw) == 24 and list(refs) == [0], 'Location')
    kind, offset, path = refs[0]
    size = int.from_bytes(raw[8:16], 'little')
    text = literal(elf, path)[offset:offset+size]
    require(kind == 1 and len(text) == size and text.endswith(b'/library/std/src/path.rs')
            and m.read(m.relative[dest], size) == text, 'path')
    c.check_table(m, dest, raw, {0: m.relative[dest]})
    return raw.hex(), offset, m.relative[dest], text.decode()


def check(m, native, elf, name, va, limited, frames):
    sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
    section = elf.get_section(sym['st_shndx'])
    code = section.data()
    require(sym['st_info']['type'] == 'STT_FUNC' and section.name.startswith('.text.')
            and sym['st_value'] == 0 and sym['st_size'] == len(code), 'extent')
    refs = links(elf, section)
    _, decoded = decode(code, 0)
    require(set(decoded) == set(refs), 'decoded operands')
    out = dict(name=name, code=code.hex(), relas=[])
    if limited and va == NEXT:
        require(len(code) == 994 and len(refs) == 14 and len(native) == 1041, 'negative')
        out['relas'] = [(x, k, a, symbol(elf, s)) for x, (k, a, s) in sorted(refs.items())]
        return out
    eh = elf.get_section_by_name('.eh_frame')
    pc, = [at for at, (kind, add, t) in links(elf, eh).items()
           if t['st_shndx'] == sym['st_shndx'] and (kind, add, t['st_value']) == (2, 0, 0)]
    require(elf.get_section_by_name('.gcc_except_table.'+name) is None, 'helper LSDA')
    frame = c.unwind(eh, pc-8, len(code))
    require(frame['rules'] == frames[hex(va)]['rules'], 'helper CFI')
    out['frame'] = frame
    _, fields = decode(native, va)
    require(list(fields.values()) == EDGES[va] and set(refs) == set(fields), 'native edges')
    for at, dest in fields.items():
        kind, add, s = refs[at]
        label = symbol(elf, s)
        detail = None
        if dest == PARSE:
            require(kind == 4 and label.endswith('25parse_next_component_back'), 'parse')
        elif dest in (INDEX, PANIC):
            end, detail = ('slice_index_fail', 0x16817e0) if dest == INDEX else ('5panic', 0x1680e60)
            require(kind == 9 and label.endswith(end) and m.relative[dest] == detail, 'GOT')
        else:
            require(kind == 2, 'PC32')
            detail = data(m, elf, s, dest)
        require(add == -4, 'addend')
        out['relas'].append((at, kind, add, label, dest, detail))
        wrong = {**fields, at: dest+1}
        c.exits.reject(lambda: c.place(code, va, wrong.items(), native))
    c.place(code, va, fields.items(), native)
    return out


def join(m, folder, parents, native, limited, frames):
    result = {}
    for crate, va, field, suffix in [('core', UTF8, 1, '9from_utf8'), ('std', NEXT, 0, '9next_back')]:
        path, = sorted(folder.glob('hl.'+crate+'-*.o'))
        elf = c.ELFFile(c.BytesIO(path.read_bytes()))
        require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'ELF type')
        name = parents[field][-1]
        require(name.endswith(suffix), 'parent call')
        row = check(m, native[va], elf, name, va, limited, frames)
        result[hex(va)] = row
        if va == NEXT:
            names = {r[3] for r in row['relas'][:6]}
            parse, = names
            require(parse.endswith('25parse_next_component_back'), 'shared callee')
            result[hex(PARSE)] = check(m, native[PARSE], elf, parse, PARSE, limited, frames)
    return result
