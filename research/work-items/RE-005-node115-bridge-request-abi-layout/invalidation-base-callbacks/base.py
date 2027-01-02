"""Resolve the two indirect base providers of the bridge cleanup personality."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'RE-009-i3923-bridge-message-token-fold-115'))
import verify as v

t = v.Target()
entry = 0x5cad7b0
print(v.TARGET_SHA, 'handler', hex(entry), hex(t.fde[entry]))
sections = {s['name']: s for s in t.secs}


def section(name):
    s = sections[name]
    return t.at(s['address'], s['size'])[1]


def objects(obj):
    data = obj.read_bytes()
    secs = v.sections(data)
    tables = {s['name']: data[s['offset']:s['offset']+s['size']] for s in secs}
    return secs, tables


def refs(obj, name):
    secs, tables = objects(obj)
    for off, info, add in struct.iter_unpack('<QQq', tables['.rela'+name]):
        idx, _, _, sec, value, _ = struct.unpack_from('<IBBHQQ', tables['.symtab'], (info >> 32)*24)
        symbol = tables['.strtab'][idx:].split(b'\0', 1)[0].decode()
        yield off, info & 0xffffffff, add+value, symbol, secs[sec]['name']


dyn = section('.dynsym')
strings = section('.dynstr')
imports = {}
relative = {}
writers = set()
for a, info, add in struct.iter_unpack('<QQq', section('.rela.dyn')):
    if not (a not in writers):
        raise AssertionError()
    writers.add(a)
    if info == 8:
        relative[a] = add
    if info & 0xffffffff == 6:
        idx, = struct.unpack_from('<I', dyn, (info >> 32)*24)
        name = strings[idx:].split(b'\0', 1)[0].decode()
        if name.startswith('_Unwind_'):
            if not (name not in imports and add == 0 and t.at(a, 8) == ('.got', bytes(8))):
                raise AssertionError()
            imports[name] = a
            print('GLOB_DAT', name, hex(a), struct.pack('<QQq', a, info, add).hex())


def build(root):
    deps = Path(root, 'release/deps')
    return {name: (obj, body, rels) for obj in deps.glob('bridge_hashes_probe.std-*.rcgu.o')
            for name, body, rels in v.functions(obj) if 'find_eh_action' in name
            or name == 'rust_eh_personality'}


def check(root):
    built = build(root)
    obj, raw, rels = built['rust_eh_personality']
    tables = objects(obj)[1]
    result = {}
    for r in rels:
        name = r['symbol']
        if not name.startswith('.data.rel.ro.'):
            continue
        image = tables[name]
        if not (image == struct.pack('<6Q', 0, 8, 8, 0, 0, 0)):
            raise AssertionError()
        slots = list(refs(obj, name))
        if not ([x[0] for x in slots] == [24, 32, 40]):
            raise AssertionError()
        candidates = []
        for off, kind, add, symbol, sec in slots:
            if not (kind == 1 and add == 0 and sec.startswith('.text.')):
                raise AssertionError()
            key = symbol or sec[6:]
            _, code, (call,) = built[key]
            if not (len(code) == 12 and call['kind'] == 9 and call['offset'] == 8):
                raise AssertionError()
            if not (call['addend'] == -4 and call['width'] == 4 and code[6:] == b'\xff\x25'+bytes(4)):
                raise AssertionError()
            dest = imports[call['symbol']]
            hits = {a for a, end in t.fde.items() if end-a == 12
                    and t.body(a) == code[:8]+struct.pack('<i', dest-a-12)}
            if not (len(hits) == 2):
                raise AssertionError()
            candidates.append(hits)
            print('ABS64', off, key, code.hex(), call, 'FDE matches', sorted(map(hex, hits)))
        def locate(groups):
            return [p-24 for p, addr in relative.items() if addr in groups[0]
                    and relative.get(p+8) in groups[1] and relative.get(p+16) in groups[2]
                    and t.at(p-24, 48) == ('.data.rel.ro', image)
                    and all(p-i not in writers for i in (8,16,24))]
        base, = locate(candidates)
        print('table', name, hex(base), image.hex(), t.at(base, 48)[1].hex())
        for off, _, _, symbol, sec in slots:
            a = relative[base+off]
            print('RELATIVE', struct.pack('<QQq', base+off, 8, a).hex(),
                  hex(a), t.body(a).hex(), 'raw equal',
                  sum(x == y for x,y in zip(built[symbol or sec[6:]][1], t.body(a))))
        if not (r['kind'] == 2 and r['addend'] == -4 and r['width'] == 4):
            raise AssertionError()
        i = r['offset']
        if not (raw[i:i+4] == bytes(4)):
            raise AssertionError()
        field = struct.pack('<i', base-entry-i-4)
        if not (field == t.body(entry)[i:i+4]):
            raise AssertionError()
        if not (struct.pack('<i', base+48-entry-i-4) != field):
            raise AssertionError()
        print('handler PC32', i, field.hex(), 'adjacent destination rejected')
        result[name] = base
    if not (len(set(result.values())) == 2):
        raise AssertionError()
    if not (len({relative[q+i] for q in result.values() for i in (24,32,40)}) == 4):
        raise AssertionError()
    a, b = sorted(result.values())
    for off in (24,32,40):
        if not (t.body(relative[a+off]) != t.body(relative[b+off])):
            raise AssertionError()
        if not (relative[a+off] != relative[b+off]):
            raise AssertionError()
        changed = t.body(relative[b+off])
        expected = t.body(relative[a+off])
        if not (changed[:8] == expected[:8] and changed[8:] != expected[8:]):
            raise AssertionError()
    print('swapped provider rejected at all three offsets')
    return result


if __name__ == '__main__':
    first, second = map(check, sys.argv[1:])
    if not (first == second):
        raise AssertionError()
    print('two builds agree, 96 file bytes, six pointer writers, four callback sites')
