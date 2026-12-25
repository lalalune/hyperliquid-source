#!/usr/bin/env python3
"""Four lock scopes of node #115 whose environment owns something: verify.py [--self-test] [--rebuild] [--write]

Code and unwind records are checked by closure.py of RE-006-node115-transport-unwind-closure-dec24. The relocation fields
are placed here. A field gets the address that the same symbol of the same compiled object has in other lock scopes of
#115, all outside the four windows. A field without such a neighbour is read from #115 and marked so.
"""
from collections import defaultdict
import copy
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

uc, require = closure.uc, closure.require
WINDOWS = {s: 'scopes' for s in (0x4f122c0, 0x4f152a0, 0x4f18bd0, 0x4f23720)}
NEIGHBOURS = 0x4f0e000, 0x4f2d000  # the run of lock scopes in #115
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
BUILT = []  # placement of each build of this run


def plain(name):
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+$', '', name)


def field(target, start, at, kind):
    """What a field of #115 holds: an address, or for a relaxed thread-local load the offset."""
    value = struct.unpack('<i', target.body(start, at + 4)[at:])[0]
    return value if kind == GOTTPOFF else start + at + 4 + value


def functions(deps):
    """(object, its name, section, offset, size, symbol) of every compiled function that can be a lock scope."""
    for path in sorted(deps.glob('driver-*.o')):
        data = path.read_bytes()
        if 'no-opt' in path.name or data[:4] != b'\x7fELF' or struct.unpack_from('<HH', data, 16) != (1, 62):
            continue
        obj = uc.Object(data)
        for names, section, offset, size in obj.functions():
            if any('LockId5track' in n for n in names):
                yield obj, section, offset, size, sorted(names)[0]


def place(deps):
    """{window: (compiled body, fields)}"""
    target, known, named, rows = uc.load_target(), defaultdict(dict), defaultdict(dict), {}
    scopes = [s for s in sorted(target.fdes) if NEIGHBOURS[0] <= s < NEIGHBOURS[1]]
    for obj, section, offset, size, _ in functions(deps):
        body, fields = obj.body(section, offset, size)
        relocations = sorted((a - offset, r) for a, r in obj.relocations(section).items() if offset <= a < offset + size)
        for start in scopes:
            code = target.body(start, target.fdes[start]['end'] - start)
            if len(code) != size or not uc.same_code(body, fields, code) or \
                    not obj.relaxed(section, offset, body, code):
                continue
            found = []
            for at, (kind, index, addend) in relocations:
                name, _, home, value, _ = obj.syms[index]
                name = obj.text(name) or f'{obj.section_name(home)}+{value + addend + 4:#x}'
                require(kind in (PC32, PLT32, GOTPCREL, GOTTPOFF), f'relocation type {kind}')
                key = id(obj), index, addend, kind == GOTTPOFF, kind == GOTPCREL
                found.append((at, kind, plain(name), key))
                if start not in WINDOWS:
                    to = field(target, start, at, kind)
                    known[key].setdefault(to, []).append([start, at])
                    named[key[0], plain(name), key[3], key[4]].setdefault(to, []).append([start, at])
            if start in WINDOWS:
                require(start not in rows, f'{start:#x}: one compiled function')
                rows[start] = bytes(body), found
    out = []
    for start, (body, found) in sorted(rows.items()):
        fields = []
        for at, kind, name, key in found:
            row = {'offset': at, 'kind': kind, 'symbol': name}
            for rule, table, index in (('neighbour', known, key), ('neighbour, by name', named, (key[0], name, key[3], key[4]))):
                values = table.get(index, {})
                if len(values) == 1:
                    (to, places), = values.items()
                    row.update(rule=rule, to=to, neighbours=len({s for s, _ in places}), witness=min(places))
                    break
                require(not values, f'{start:#x}+{at}: the neighbours differ')
            else:
                row.update(rule='read', to=field(target, start, at, kind))
            fields.append(row)
        out.append({'start': hex(start), 'bytes': len(body), 'body': body.hex(), 'fields': fields})
    return out


def scopes(out, env):
    deps = closure.cargo(HERE / 'harness', out, dict(env, RUSTFLAGS='-Csave-temps'))
    BUILT.append(place(deps))
    return [deps]


def fill(row):
    """The compiled body with its fields. A thread-local load becomes a move of the offset (x86-64 psABI, IE to LE)."""
    start, out = int(row['start'], 16), bytearray.fromhex(row['body'])
    for f in row['fields']:
        at, value = f['offset'], f['to'] - start - f['offset'] - 4
        if f['kind'] == GOTTPOFF:
            rex, op, modrm = out[at - 3:at]
            require(op == 0x8b and modrm & 0xc7 == 5, f'{start:#x}+{at}: not a thread-local load')
            out[at - 3:at] = bytes([0x48 | (rex & 4) >> 2, 0xc7, 0xc0 | modrm >> 3 & 7])
            value = f['to']
        out[at:at + 4] = struct.pack('<i', value)
    return bytes(out)


def check(target, rows, placed):
    require([int(r['start'], 16) for r in rows] == sorted(WINDOWS), 'one placement per window')
    require(placed == b''.join(map(fill, rows)), 'placed.bin is not the compiled bodies with the fields')
    calls = defaultdict(set)
    for row in rows:
        start = int(row['start'], 16)
        require(row['bytes'] == target.fdes[start]['end'] - start, f'{start:#x}: extent')
        for f in row['fields']:
            here = f"{start:#x}+{f['offset']}"
            if f['rule'] == 'read':
                if f['kind'] == PLT32:
                    require(f['to'] in target.fdes, f'{here}: not a function')
                calls[start, f['symbol']].add(f['to'])
            else:
                other, at = f['witness']
                require(other not in WINDOWS and other in target.fdes, f'{here}: witness')
                require(field(target, other, at, f['kind']) == f['to'], f'{here}: the witness has another address')
        require(fill(row) == target.body(start, row['bytes']), f'{start:#x}: differs from #115')
    require(all(len(v) == 1 for v in calls.values()), 'one symbol is read with two addresses')


def controls(target, rows, placed):
    def first(copied, rule):
        return next(f for f in copied[1]['fields'] if f['rule'].startswith(rule))

    def code(copied):
        copied[0]['body'] = f"{int(copied[0]['body'][:2], 16) ^ 1:02x}" + copied[0]['body'][2:]

    def tls(copied):
        next(f for f in copied[2]['fields'] if f['kind'] == GOTTPOFF)['to'] ^= 8

    def swap(copied):
        a, b = (next(f for f in copied[i]['fields'] if 'closure' in f['symbol'] and f['rule'] == 'read') for i in (0, 1))
        a['to'], b['to'] = b['to'], a['to']

    cases = {'code bit': code, 'thread-local offset': tls, 'operations of the twins exchanged': swap,
             'neighbour address bit': lambda c: first(c, 'neighbour').update(to=first(c, 'neighbour')['to'] ^ 1),
             'read address bit': lambda c: first(c, 'read').update(to=first(c, 'read')['to'] ^ 1),
             'witness inside a window': lambda c: first(c, 'neighbour').update(witness=[0x4f152a0, 0]),
             'extent': lambda c: c[3].update(bytes=c[3]['bytes'] - 1)}
    for name, damage in cases.items():
        copied = copy.deepcopy(rows)
        damage(copied)
        for data in (placed, None):  # with the stored bytes, and with bytes that agree with the damaged record
            try:
                check(target, copied, b''.join(map(fill, copied)) if data is None else data)
            except ValueError:
                continue
            raise SystemExit(f'control accepted: {name}')
        print(f'control rejected: {name}')


def main():
    status = closure.main(HERE, 'foundation', WINDOWS, {'scopes': scopes})
    target, path = uc.load_target(), HERE / 'placement.json'
    if BUILT:
        first, second = json.loads(json.dumps(BUILT))
        require(first == second, 'the placements of the two builds differ')
        if '--write' in sys.argv:
            path.write_text(json.dumps(first, indent=1) + '\n')
            (HERE / 'placed.bin').write_bytes(b''.join(map(fill, first)))
        require(json.loads(path.read_text()) == first, 'placement.json differs from the build')
        print('placement of both builds equals placement.json')
    rows, placed = json.loads(path.read_text()), (HERE / 'placed.bin').read_bytes()
    check(target, rows, placed)
    for row in rows:
        rules = defaultdict(int)
        for f in row['fields']:
            rules[f['rule']] += 1
        print(f"{row['start']}: {row['bytes']}/{row['bytes']} bytes equal; "
              + ', '.join(f'{n} {r}' for r, n in sorted(rules.items())))
    if '--self-test' in sys.argv:
        controls(target, rows, placed)
    return status


if __name__ == '__main__':
    sys.exit(main())
