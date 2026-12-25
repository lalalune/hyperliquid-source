"""Compare complete compiler outputs of two source variants. No target input."""
import json
from pathlib import Path
import struct
import sys

from erase import GROUPS, HERE, body, digest, disp, elf, need, relative, section, shape

FIELDS = [(15, 2, -4), (36, 2, -4), (92, 4, -4)]
MODES = ('sibling', 'swap', 'absent', 'late')


def diff(a, b):
    need(len(a) == len(b), 'different file sizes')
    return [[i, x, y] for i, (x, y) in enumerate(zip(a, b)) if x != y]


def object_record(raw, mode):
    o = elf.Object(raw)
    rel = o.relocations

    def select(*parts):
        return [i for i in range(len(o.sh)) if o.section_name(i).startswith('.text.')
                and all(x in o.section_name(i) for x in parts)]

    def target(i, p):
        kind, sym, add = rel(i)[p]
        _, _, shndx, value, _ = o.syms[sym]
        need(shndx and value == 0 and add == (0 if kind == 1 else -4), 'section start')
        return shndx

    def symbol(i, p):
        return o.text(o.syms[rel(i)[p][1]][0])

    def fields(i):
        return [(p, k, a) for p, (k, _, a) in rel(i).items()]

    (ctor,) = select('Quantity', '4init')
    (marker,) = select('Marker', '5visit')
    (leaf,) = select('Marker', '8children')
    (dynamic,) = select('.text.dynamic')
    (direct,) = select('.text.direct')
    first, second = callers = select('Quantity', '5visit')
    inspect = select('7inspect')
    if mode == 'absent':
        need(not inspect, 'unused method retained')
    else:
        (s,) = inspect
        need(s > second if mode == 'late' else s < ctor, 'ancillary emission order')
        need(fields(s) == [(23, 9, -4)] and symbol(s, 23) == 'word_out', 'devirtualization')
    need(ctor < first < second and len(o.section(ctor)) == 77, 'constructor')
    need(fields(ctor) == [(11, 9, -4), (73, 9, -4)], 'constructor imports')
    need(symbol(ctor, 11) == 'malloc' and symbol(ctor, 73).endswith('handle_alloc_error'), 'allocation')
    need(len(o.section(marker)) == 12 and not fields(marker), 'marker method')
    need(len(o.section(leaf)) == 6 and fields(leaf) == [(2, 9, -4)] and
         symbol(leaf, 2) == 'new_marker', 'marker allocation')
    need(o.section(first) == o.section(second) and len(o.section(first)) == 101, 'unlinked twins')

    def check_table(t, width, align):
        need(o.section_name(t).startswith('.data.rel.ro.'), 'table section')
        need(o.section(t) == struct.pack('<5Q', 0, width, align, 0, 0), 'table contents')
        need(fields(t) == [(24, 1, 0), (32, 1, 0)], 'method relocations')
        return [target(t, 24), target(t, 32)]

    outer = target(dynamic, 6)
    dynamic_caller, init = check_table(outer, 8, 8)
    direct_caller = target(direct, 36)
    need(fields(dynamic) == [(6, 2, -4)] and fields(direct)[:2] == [(25, 4, -4), (36, 4, -4)],
         'external routes')
    need(init == ctor == target(direct, 25) and sorted([dynamic_caller, direct_caller]) == callers,
         'distinct routes with shared constructor')
    word = target(first, 15)
    need(all('Word' in o.section_name(x) for x in check_table(word, 8, 8)), 'word')
    tables = [target(i, 36) for i in callers]
    need(word < min(tables) < max(tables) < outer, 'order of data sections')
    uses = [(j, p) for j in o.rela for p, (_, sym, _) in rel(j).items() if o.syms[sym][2] in tables]
    need(sorted(uses) == [(i, 36) for i in callers], 'single-use markers')
    records = []
    for i, table in zip(callers, tables):
        need(fields(i) == FIELDS and target(i, 15) == word and '6groups5group' in symbol(i, 92),
             'caller fields')
        need(check_table(table, 0, 1) == [marker, leaf], 'same marker methods')
        # ELF64 RELA (r_offset, r_info, r_addend), symbol in high 32 bits of r_info.
        sym_pos = o.rela[i][4] + 24 + 12
        sym = rel(i)[36][1]
        need(struct.unpack_from('<I', raw, sym_pos)[0] == sym, 'symbol index')
        records.append(dict(section=i, name=o.section_name(i), symbol=sym, symbol_pos=sym_pos,
                            table=table, table_name=o.section_name(table), methods=rel(table),
                            relas=rel(i), path='dynamic' if i == dynamic_caller else 'direct'))
    return dict(callers=records, inspect=inspect, constructor=ctor, word=word, outer=outer,
                shape=dict(caller=digest(o.section(first)), marker=digest(o.section(marker)),
                           leaf=digest(o.section(leaf)), constructor=digest(o.section(ctor))))


def link_record(raw, obj, pie):
    image = elf.Image(raw)
    rel = relative(image)

    def symbols(*parts):
        return sorted(a for s, a in image.symbols.items() if all(x in s for x in parts))

    def pc(a, off):
        return disp(body(image, a), a, off)

    one, two = callers = symbols('Quantity', '5visit')
    (ctor,) = symbols('Quantity', '4init')
    (group,) = symbols('5probe6groups5group')
    (marker,) = symbols('probe..Marker', '5visit')
    (leaf,) = symbols('probe..Marker', '8children')
    need(ctor + 80 == one and one + 112 == two, 'linked code order')
    need(len(body(image, ctor)) == 77 and digest(body(image, marker)) == obj['shape']['marker'],
         'linked marker or constructor')
    outer = pc(image.symbols['dynamic'], 6)
    direct = image.symbols['direct']
    need(rel[outer + 32] == ctor == pc(direct, 25), 'linked shared constructor')
    routes = {'dynamic': rel[outer + 24], 'direct': pc(direct, 36)}
    tables = [pc(x, 36) for x in callers]
    need(abs(tables[0] - tables[1]) == 40, 'linked table stride')
    need((tables[0] < tables[1]) == (obj['callers'][0]['table'] < obj['callers'][1]['table']),
         'changed table order')
    for x, t, record in zip(callers, tables, obj['callers']):
        need(shape(body(image, x), (15, 36, 92)) == obj['shape']['caller'], 'linked caller')
        need(routes[record['path']] == x and pc(x, 15) == pc(one, 15) and pc(x, 92) == group,
             'linked role')
        at = image._offset('.data.rel.ro', t)
        need(struct.unpack_from('<3Q', raw, at) == (0, 0, 1), 'linked marker header')
        need((rel[t+24], rel[t+32]) == (marker, leaf), 'linked duplicate methods')
    note = []
    if pie:
        build = section(image, '.note.gnu.build-id')
        need(struct.unpack_from('<III4s', build) == (4, 20, 3, b'GNU\0') and len(build) == 36, 'GNU note')
        at = image.secs['.note.gnu.build-id']['offset'] + 16
        note = [at, at+20]
    return dict(sha256=digest(raw), size=len(raw), callers=callers, routes=routes,
                field_offsets=[image._offset('.text', a) + 36 for a in callers], tables=tables,
                group_size=len(body(image, group)), marker_methods=[marker, leaf],
                marker_sizes=[len(body(image, a)) for a in (marker, leaf)], build_id_range=note)


def run_pair(work, mode):
    swap = mode in ('sibling', 'swap')
    a, b = dirs = [work / f'{mode}-{kind}' for kind in 'ab']
    left, right = [{p.name: p.read_bytes() for p in d.glob('*.o')} for d in dirs]
    need(left.keys() == right.keys() and len(left) == 7, 'object inventory')
    (owner,) = [n for n in left if b'.text.dynamic' in left[n]]
    need(all(left[n] == right[n] for n in left if n != owner), 'additional changed objects')
    outputs = [object_record(files[owner], mode) for files in (left, right)]
    delta = diff(left[owner], right[owner])
    expected = [r['symbol_pos'] for r in outputs[0]['callers']] if swap else []
    need([d[0] for d in delta] == expected, 'object byte differences')
    if swap:
        need([r['symbol'] for r in outputs[0]['callers']] ==
             [r['symbol'] for r in reversed(outputs[1]['callers'])], 'marker identities')
    hashes = {name: [digest(left[name]), digest(right[name])] for name in sorted(left)}
    result = dict(owner=owner, object_hashes=hashes, objects=outputs, object_delta=delta)
    for name in (['probe.so', 'full/probe'] if mode == 'sibling' else ['probe.so']):
        blobs = [(d / name).read_bytes() for d in dirs]
        pair = [link_record(data, obj, name == 'full/probe') for data, obj in zip(blobs, outputs)]
        delta = diff(*blobs)
        positions = [pos for pos, _, _ in delta]
        expected = pair[0]['field_offsets'] if swap else []
        if pair[0]['build_id_range']:
            expected = list(range(*pair[0]['build_id_range'])) + expected
        need(positions == expected, f'{mode} {name} unexpected linked difference')
        result[name] = dict(links=pair, delta=delta)
    print(f"{mode} 7 objects {len(result['object_delta'])} differing bytes, "
          f"shared link {len(result['probe.so']['delta'])}" +
          (f", PIE {len(result['full/probe']['delta'])} including GNU build ID" if mode == 'sibling' else ''))
    return result


def main(work):
    for p in (HERE / 'probe.rs', GROUPS):
        need(p.read_bytes() == (work / p.name).read_bytes(), f'input mismatch {p.name}')
    report = dict(probe=digest((work / 'probe.rs').read_bytes()), groups=digest(GROUPS.read_bytes()),
                  modes={m: run_pair(work, m) for m in MODES})
    out = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    (work / 'compiler.json').write_bytes(out)
    print('compiler.json', digest(out))
    if (HERE / 'compiler.json').exists():
        need(out == (HERE / 'compiler.json').read_bytes(), 'compiler output drift')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
