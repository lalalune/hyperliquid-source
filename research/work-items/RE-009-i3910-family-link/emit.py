"""RE-009 #3910. Read post-ThinLTO Rust objects only. No node input."""
from pathlib import Path
import json
from struct import unpack_from
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-home-placement'))
from extract import check, elf, frame, function, relas, symbols


# Follow actual direct calls from the compiler-produced generic specialization.
# The local and exported drop symbols have separate codegen-unit bodies.
FOLLOW = {
    168: ('fold', '4fold17h'),
    371: ('collect', '9from_iter17h'),
    389: ('path', '8to_cpath17h'),
    586: ('error', 'io..error..Error'),
    670: ('options', 'OptionsMustOutliveDB'),
    1294: ('names', '9from_iter17h'),
    2707: ('insert', '6insert17h'),
    3486: ('handles', 'BTreeMap'),
    4348: ('dying', '10dying_next17h'),
    4786: ('descriptor', 'ColumnFamilyDescriptor'),
    4961: ('release', 'ColumnFamilyDescriptor'),
    5064: ('descriptors', 'ColumnFamilyDescriptor'),
    5557: ('strings', 'CString'),
    5567: ('local_vec', 'ColumnFamilyDescriptor'),
    5583: ('map_drop', 'BTreeMap'),
    5625: ('lifetime_vec', 'OptionsMustOutliveDB'),
}
MEASURED = ('open', 'descriptor', 'release', 'local_vec', 'descriptors', 'block')
DATA = {531: 'directory', 3148: 'null_db', 3308: 'null_handle', 4465: 'panic_text', 4472: 'location'}


def unwind(obj, name):
    if obj.get_section_by_name('.gcc_except_table.' + name):
        return frame(obj, name)
    data = obj.get_section_by_name('.eh_frame').data()
    p, = (pos - 8 for pos, k, a, label, *_ in relas(obj, '.eh_frame')
          if (k, a, label) == (2, 0, '.text.' + name))
    cie = p + 4 - unpack_from('<I', data, p + 4)[0]

    def record(at):
        n = unpack_from('<I', data, at)[0] + 4
        check(4 < n and 0 <= at <= len(data) - n, 'invalid extent')
        return data[at:at+n].hex()

    check(data[p+16] == 0 and data[cie+9:cie+12] == b'zR\0', 'leaf CIE')
    return dict(cie=record(cie), fde=record(p), lsda='')


def resolve_data(files, fields):
    data = {}
    pending = {}
    for offset, role in DATA.items():
        _, k, _, label, sec, at = fields[offset]
        check(k == 2 and at == 0, 'literal form')
        if sec is None:
            pending[label] = role
        else:
            raw = sec.data()[at:]
            if sec.name == '.rodata.str1.1':
                raw = raw[:raw.index(0) + 1]
            data[role] = dict(symbol=label, raw=raw.hex(), section=sec.name, alignment=sec['sh_addralign'])
    for path in files:
        obj = elf(path)
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym.name not in pending or not isinstance(sym['st_shndx'], int):
                continue
            sec = obj.get_section(sym['st_shndx'])
            start, size = sym['st_value'], sym['st_size']
            raw = sec.data()[start:start+size]
            role = pending.pop(sym.name)
            data[role] = dict(symbol=sym.name, raw=raw.hex(), section=sec.name, alignment=sec['sh_addralign'])
            if role == 'location':
                edge, = (r for r in relas(obj, sec.name) if start <= r[0] < start + size)
                pos, kind, add, label, target, value = edge
                check(pos == start and kind == 1 and target and add == 0, 'Location filename')
                length, line, column = unpack_from('<QII', raw, 8)
                filename = target.data()[value:value + length]
                if filename.endswith(b'/rocksdb-0.21.0/src/db_options.rs'):
                    data[role].update(file_suffix='rocksdb-0.21.0/src/db_options.rs')
                else:
                    check(filename.endswith(b'/rocksdb/src/db_options.rs'), 'crate source path')
                    data[role].update(file_suffix='rocksdb/src/db_options.rs', filename=filename.hex())
                data[role].update(line=line, column=column)
        if not pending:
            break
    check(not pending, 'unresolved compiler literals')
    return data


def collect(folder):
    paths = symbols(folder)
    root, = (name for name in paths if '7open_cf17h' in name and 'DBCommon' in name)
    groups, sections, refs = {}, {}, {}

    def read(role, name, objects):
        obj, code, edges = function({name: objects}, name)
        path, = objects
        groups.setdefault(path, len(groups))
        sections[role] = row = dict(symbol=name, unit=groups[path], raw=code.data().hex())
        if role in MEASURED:
            row.update(unwind(obj, name))
        refs[role] = {r[0]: r for r in edges}
        row['fields'] = [[p, k, a, n] for p, k, a, n, *_ in edges]

    def follow(parent, offset, role, token):
        _, k, a, label, sec, at = refs[parent][offset]
        check(k == 4 and a == -4 and token in label and at == 0, 'call identity ' + role)
        name = label.removeprefix('.text.')
        read(role, name, [list(groups)[sections[parent]['unit']]] if sec else paths[name])

    read('open', root, paths[root])
    for offset, (role, token) in FOLLOW.items():
        follow('open', offset, role, token)
    follow('descriptor', 174, 'block', 'BlockBasedOptionsMustOutliveDB')
    follow('names', 202, 'external_strings', 'CString')
    follow('handles', 404, 'pairs', 'ColumnFamily')
    check({sections[r]['unit'] for r in ('open', 'block', 'descriptor', 'local_vec',
                                          'error', 'strings', 'lifetime_vec')} == {0}, 'local CGU')
    shared = {sections[r]['unit'] for r in ('options', 'release', 'descriptors', 'external_strings')}
    check(len(shared) == 1 and 0 not in shared, 'shared CGU')
    data = resolve_data(sorted(folder.glob('*.rcgu.o')), refs['open'])
    return dict(sections=sections, literals=data)


if __name__ == '__main__':
    result = collect(Path(sys.argv[1]))
    if sys.argv[2:] == ['--location']:
        result = result['literals']['location']
        check('filename' in result, 'expected remapped build')
    else:
        check(len(sys.argv) == 2, 'usage: emit.py OBJECTS [--location]')
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))
