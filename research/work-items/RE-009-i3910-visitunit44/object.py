"""Extract the compiler's own section identities, without any node input."""
import json
from pathlib import Path
import struct
import sys
from blind import GROUPS, HERE, digest, elf, need

PACKET = Path('research/work-items/RE-009-i3910-rayvisit42')
SCOPE = {
    'amounts': dict(parent=18, reserve=139, usdc_ntl=6, usdc_ntli=6, ntl=6, ntli=6),
    'risk': dict(limits=165, backstop=177, state=None),
}
SYMBOLS = {'PVS': 'parent', 'RESERVE': 'reserve', 'HIL': 'backstop', 'LIMITS': 'limits', 'STATE': 'state'}
ARITIES = {347: 2, 712: 4, 847: 5, 1001: 6}


def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True) + '\n').encode()


def frame(raw):
    return {k: raw[k].hex() if isinstance(raw[k], bytes) else raw[k] for k in elf.FIELDS}


def section_index(obj, idx, pos):
    k, symbol, addend = obj.relocations(idx)[pos]
    _, _, target, offset, _ = obj.syms[symbol]
    need(target and offset == 0 and addend == (0 if k == 1 else -4), 'named entry offset')
    return target


def capture(data, family, models, library):
    obj = elf.Object(data)
    tables, names, layouts = {}, {}, {}
    funcs = {}
    for aliases, i, ofs, n in obj.functions():
        if not ofs and len(obj.section(i)) == n:
            for name in aliases:
                funcs[name] = i
    for name in sorted(funcs):
        if not name.startswith('unit_'):
            continue
        role = name.removeprefix('unit_')
        i = funcs[name]
        getter = obj.relocations(i)
        need(list(getter) == [6] and getter[6][0] == 2 and len(obj.section(i)) == 11, 'table getter')
        j = section_index(obj, i, 6)
        need(j not in names and obj.section_name(j).startswith('.data.rel.ro.'), 'distinct type tables')
        names[j] = role
        zero, length, align, p, q = struct.unpack('<5Q', obj.section(j))
        methods = obj.relocations(j)
        need(not any((zero, p, q)) and list(methods) == [24, 32] and
             all(k == 1 and a == 0 for k, _, a in methods.values()), 'descriptor layout')
        target = [section_index(obj, j, offset) for offset in (24, 32)]
        tables[role] = dict(section=j, getter=i, getter_symbol=getter[6][1], size=length,
                            align=align, methods=target, visit_sha256=digest(obj.section(target[0])))
    for i in range(len(obj.sh)):
        suffix = obj.section_name(i).removeprefix('.data.rel.ro.')
        if suffix in SYMBOLS:
            pos, count = struct.unpack('<2Q', obj.section(i))
            need(pos == 0 and obj.relocations(i)[0][0] == 1, 'layout data relocation')
            raw = obj.section(section_index(obj, i, 0))
            layouts[SYMBOLS[suffix]] = list(struct.unpack('<' + 'Q' * count, raw))
    callers, groups = {}, {}
    for name, key in SCOPE[family].items():
        if name in funcs:
            i = funcs[name]
        else:
            i = tables[name]['methods'][0]
            need(i in funcs.values() and 'Quantity' in obj.section_name(i), 'wrapper method')
        raw = obj.section(i)
        fields = []
        for off, (kind, symbol, addend) in obj.relocations(i).items():
            need(raw[off:off+4] == bytes(4) and addend == -4, 'nonempty operand')
            sec = section_index(obj, i, off)
            if kind == 2:
                role = names[sec]
                need(tables[role]['getter_symbol'] == symbol, 'table symbol differs from getter')
            else:
                need(kind == (9 if library else 4) and '6groups5group' in obj.section_name(sec),
                     'group relocation')
                g = obj.section(sec)
                arity = ARITIES[len(g)]
                role = f'group{arity}'
                groups[role] = dict(size=len(g), section=sec, sha256=digest(g),
                                    offsets=list(obj.relocations(sec)))
            fields.append(dict(offset=off, section=sec, symbol=symbol, role=role, kind=kind, addend=addend))
        measured = frame(obj.frame(i, 0))
        if key is not None and not library:
            old = models[str(key)]
            need(raw.hex() == old['body'] and old['frame'] == measured, 'original unlinked model or FDE')
            for new, prior in zip(fields, old['fields'], strict=True):
                need(all(new[k] == prior[k] for k in ('offset', 'kind', 'addend')), 'relocation drift')
                if new['kind'] == 2:
                    t = tables[new['role']]
                    need([t['size'], t['align']] == prior['vtable'][1:], 'typed descriptor extent')
        callers[name] = dict(symbol=obj.section_name(i), section=i, fields=fields,
                             body=raw.hex(), frame=measured, earlier_model=key)
    return dict(sha256=digest(data), callers=callers, layouts=layouts, groups=groups, tables=tables)


def main(work):
    for path in [HERE / 'types.rs', GROUPS]:
        need(path.read_bytes() == (work / path.name).read_bytes(), 'source copy')
    previous = (PACKET / 'sections.json').read_bytes()
    need(digest(previous) == '828199f914ce55232c5859ba106d3283a2f037e8e2299002f2e2cf60c00439c3',
         'prior unlinked model pin')
    models = json.loads(previous)['models']
    result = dict(source_sha256=digest((HERE / 'types.rs').read_bytes()), groups_sha256=digest(GROUPS.read_bytes()))
    for family in SCOPE:
        entry = capture((work / (family+'.o')).read_bytes(), family, models, False)
        other = capture((work / (family+'-lib.o')).read_bytes(), family, models, True)
        need(entry['layouts'] == other['layouts'], 'alternate layout drift')
        losses = {}
        for name, row in entry['callers'].items():
            ctrl = other['callers'][name]
            n = len(bytes.fromhex(row['body']))
            lib = len(bytes.fromhex(ctrl['body']))
            need(n+1 == lib and row['fields'][-1]['kind'] == 4 and ctrl['fields'][-1]['kind'] == 9,
                 'expected GOT control')
            losses[name] = dict(size=lib, sha256=digest(bytes.fromhex(ctrl['body'])), call=ctrl['fields'][-1])
            print(f'{family} {name} {n}B  RELA', ' '.join(f"+{f['offset']}={f['role']}" for f in row['fields']),
                  f'  lib control {lib}B')
        entry['library_control'] = dict(sha256=other['sha256'], rows=losses)
        result[family] = entry
    out = encode(result)
    (work / 'objects.json').write_bytes(out)
    print('objects.json', digest(out))
    if (HERE / 'objects.json').exists():
        need((HERE / 'objects.json').read_bytes() == out, 'Rust object drift')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
