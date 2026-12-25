"""#3910. Export compiler sections only. The capture is not a build input."""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
import sys

from elftools.elf.elffile import ELFFile

# Assign one role per distinct compiler symbol, in first RELA use order.
# Repeated uses and nonstandard addends come from the object, not this table.
ROLES = {
    'scan': """
        home checkpoint format is_dir directory_location directories
        string no_outer limited display error free clone canonical split
        borrowed complete is_file marker malloc memcpy rows mode rejects
        vtable once_location once paths_debug rejected_debug none set empty
        dying map_location unwrap handle drop_rows drop_paths drop_map resume panic
    """,
    'inline': """
        mode home checkpoint format is_dir directory_location directories clone
        string no_outer limited display error free canonical split borrowed
        complete is_file marker malloc memcpy rows rejects vtable once_location
        once paths_debug rejected_debug none set empty dying map_location
        unwrap handle panic drop_rows drop_paths drop_map resume
    """,
    'select': 'mode scan free vtable once_location once resume panic',
    'prune': """
        scan collect now timestamp config count optional warning chrono borrowed
        limited message print free is_dir remove retry insertion vtable
        once_location once driftsort drop_rows resume drop_paths drop_iter panic
    """
}
LITERALS = set('checkpoint no_outer display complete none empty timestamp warning message remove'.split())
TEMPLATES = set('home string borrowed split limited clone paths_debug rejected_debug dying '
                'drop_rows drop_paths drop_map optional chrono insertion drop_iter'.split())


def check(condition, message):
    if not condition:
        raise ValueError(message)


def elf(path):
    return ELFFile(BytesIO(path.read_bytes()))


def symbols(folder):
    paths = {}
    for path in sorted(Path(folder).glob('*.rcgu.o')):
        file = elf(path)
        for section in file.iter_sections():
            if section.name.startswith('.text.'):
                name = section.name[6:]
                paths.setdefault(name, []).append(path)
    return paths


def relas(file, name):
    section = file.get_section_by_name('.rela' + name)
    if section is None:
        return
    table = file.get_section(section['sh_link'])
    for rel in section.iter_relocations():
        sym = table.get_symbol(rel['r_info_sym'])
        sec = file.get_section(sym['st_shndx']) if isinstance(sym['st_shndx'], int) else None
        label = sym.name or sec.name
        yield rel['r_offset'], rel['r_info_type'], rel['r_addend'], label, sec, sym['st_value']


def frame(file, name):
    section = '.text.' + name
    lsda = file.get_section_by_name('.gcc_except_table.' + name)
    data = file.get_section_by_name('.eh_frame').data()
    edges = {p: (k, a, n) for p, k, a, n, *_ in relas(file, '.eh_frame')}
    pos, = (p - 8 for p, edge in edges.items() if edge == (2, 0, section))

    def entry(p):
        size = unpack_from('<I', data, p)[0] + 4
        check(size > 4 and 0 <= p <= len(data) - size, 'frame length')
        return data[p:p + size].hex()

    cie = pos + 4 - unpack_from('<I', data, pos + 4)[0]
    check(edges[cie + 19][0:2] == (2, 0) and 'rust_eh_personality' in edges[cie + 19][2],
          'CIE personality')
    check(data[pos + 16] == (4 if lsda else 0), 'FDE augmentation')
    if lsda:
        check(edges[pos + 17] == (2, 0, lsda.name), 'LSDA reference')
        check(not list(relas(file, lsda.name)), 'unexpected LSDA relocations')
    return dict(cie=entry(cie), fde=entry(pos), lsda=lsda.data().hex() if lsda else '')


def function(paths, name):
    path, = paths[name]
    file = elf(path)
    text = file.get_section_by_name('.text.' + name)
    sym, = file.get_section_by_name('.symtab').get_symbol_by_name(name)
    check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
          sym['st_size'] == text['sh_size'], 'STT_FUNC ' + name)
    return file, text, sorted(relas(file, text.name))


def extract(paths, key, fragment):
    name, = (n for n in paths if n == fragment or fragment + '17h' in n)
    file, code, fields = function(paths, name)
    roles = dict(zip(dict.fromkeys(f[3] for f in fields), ROLES[key].split(), strict=True))
    result = dict(symbol=name, body=code.data().hex(), **frame(file, name))
    result['fields'] = [[p, k, a, roles[n]] for p, k, a, n, *_ in fields]
    result['symbols'] = syms = {}
    for offset, kind, addend, label, section, at in fields:
        check(kind in (2, 4, 9) and code.data()[offset:offset + 4] == bytes(4), 'RELA field')
        role = roles[label]
        if role in syms:
            continue
        meta = syms[role] = {'symbol': label}
        if role in LITERALS:
            raw = section.data()[at:]
            if section.name == '.rodata.str1.1':
                raw = raw[:raw.index(0) + 1]
            meta['literal'] = raw.hex()
        elif section is not None and section.name.startswith('.data'):
            meta['data'] = section.data()[at:].hex()
        target = label.removeprefix('.text.')
        if target in paths:
            # A local section symbol must resolve in the same codegen unit.
            # Keep other CGUs with the same Rust name distinct (notably Split).
            candidates = [paths[name][0]] if section else paths[target]
            _, body, refs = function({target: candidates}, target)
            if role == 'split':
                other, = (q for q in paths[target] if q not in candidates)
                _, alt, fields = function({target: [other]}, target)
                meta['other_cgu'] = dict(code=alt.data().hex(),
                                         relas=[[p, k, a] for p, k, a, *_ in fields])
            meta.update(size=body['sh_size'], sha256=sha256(body.data()).hexdigest())
            if role in TEMPLATES:
                check(all(k in (2, 4, 9) and body.data()[p:p+4] == bytes(4)
                          for p, k, *_ in refs), 'helper field')
                meta.update(code=body.data().hex(), relas=[[p, k, a] for p, k, a, *_ in refs])
    return result


def main(outlined, inline, prune):
    paths = symbols(outlined)
    data = {
        'scan': extract(paths, 'scan', '15checkpoint_scan4scan'),
        'select': extract(paths, 'select', '15checkpoint_scan5exact'),
        'inline': extract(symbols(inline), 'inline', '15checkpoint_scan5exact'),
        'prune': extract(symbols(prune), 'prune', 'prune'),
    }
    print(json.dumps(data, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    main(*sys.argv[1:])
