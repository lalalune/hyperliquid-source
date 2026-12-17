"""Compare the vector selector's 16 Error methods and their data dependencies."""
import json
import runpy
import sys
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
extract = runpy.run_path(str(parent/'error-trait-tables/check.py'))['extract']
from check import SHA256, compare, dest, graph, load_image, require, sha
sys.path.insert(0, str(parent))
from verify_scan import ERROR_TRAITS, GOT

im = load_image()
rel = im.relative()
print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])


def read(va, size):
    p = im.offset(va)
    return im.blob[p:p+size]


def body(va):
    return read(va, im.exact_fde(va)[1]-va)


def pair(a, b):
    src = extract(a)
    require(src == extract(b), 'build drift')
    return src


src = pair(*sys.argv[1:3])
default = pair(*sys.argv[3:5])
root = dest(body(0x4303220), 0x4303220, 8)
require(root == 0x6484648, 'vector constructor')
print('root', hex(root), body(0x4303220).hex())
downcast = rel[root+24]
((_, _, fields), _) = graph(sys.argv[1])[1][6]
(n, k, a), = fields
string = dest(body(downcast), downcast, n)
require((k, a) == (2, -4) and string == 0x454c30 and
        all(graph(d)[0] == read(string, 16) for d in sys.argv[1:]), 'String ID')
print('String', hex(downcast), body(downcast).hex(), hex(string), read(string, 16).hex())
rows = []
slots = {(0,0): 0x64df4a0, (0,24): 0x64df700, (0,32): 0x64df720, (1,24): 0x64dfc18}
extra = {0x64df720: (0x167fa70, 'Formatter3pad'), 0x64dfc18: (0x14566a0, 'debug')}
constants = [0x451f00, 0x455710]
for i, (raw, display, methods) in enumerate(src):
    accessor = rel[root+8+i*8]
    table = dest(body(accessor), accessor, 6 if i else 7)
    sub = rel[table+40]
    expected, entries = ERROR_TRAITS[table]
    print('accessor', hex(accessor), body(accessor).hex(), hex(table), hex(sub))
    offsets = sorted([*methods, 40])
    require(expected == accessor and tuple(rel[table+n] for n in offsets) == entries,
            'slot map')
    require(rel[sub] == rel[table] and rel[sub+24] == rel[table+32], 'Display links')
    for addr, layout in [(table, raw), (sub, display)]:
        actual = read(addr, len(layout))
        print('table', hex(addr), actual.hex(), layout.hex())
        require(actual == layout and addr+8 not in rel and addr+16 not in rel, 'table')
    for off, (name, b, refs) in methods.items():
        va = rel[table+off]
        x = body(va)
        old_name, before, old_refs = default[i][2][off]
        print('method', off, hex(va), name, b.hex(), x.hex(), refs)
        require(old_name == name, 'role')
        if i and off == 0:
            require(len(before) == 84 and len(x) == 90 and va == 0x4230e90, 'old extent')
            print('default mismatch', before.hex(), old_refs)
        else:
            require(before == b and [r[:3]+r[4:] for r in old_refs] ==
                    [r[:3]+r[4:] for r in refs], 'variant bytes or data')
        masks = [dict(offset=n, kind=k, addend=a, width=4) for n,k,a,_,_ in refs]
        result = compare(b, x, masks)
        require(result['relocation_qualified'], 'function mismatch')
        targets = []
        row = dict(start=va, end=va+len(x), source_sha256=sha(b), target_sha256=sha(x),
                   relocations=masks, targets=targets, **result)
        for n,k,a,symbol,data in refs:
            to = dest(x, va, n)
            targets.append(to)
            require(a == -4, 'addend')
            if data:
                value = read(to, len(data))
                print('data', hex(to), data.hex(), value.hex())
                require(k == 2, 'PC32')
                row.update(data_equal=value == data)
                if off == 56:
                    print('default wrapper', old_refs[0][-1].hex())
                    require(to == constants[i] and len(data) == 16 and data != value,
                            'wrapper ID divergence')
                else:
                    require(off == 64 and len(data) == 40 and value == data, 'description')
            elif k == 4:
                require(i and off == 0 and to == (0x3f80af0 if 'LazyLock' in symbol
                        else 0x63f0a50 if symbol == '_Unwind_Resume' else None), 'direct')
            else:
                slot = 0x64df4a0 if off == 0 else slots[i,off]
                target, tag = (GOT | extra)[slot]
                require(k == 9 and to == slot and rel[to] == target and tag in symbol, 'GOT')
                print('GOT', hex(to), hex(target))
        for pos in range(len(x)):
            bad = bytearray(x)
            bad[pos] ^= 1
            require(not compare(b, bad, masks)['relocation_qualified'] or
                    [dest(bad, va, n) for n,*_ in refs] != targets, 'surviving mutation')
        print('rejected one bit per byte', len(x))
        rows.append(row)
require(len({r['start'] for r in rows}) == 16, 'duplicate')
print('raw, total, controls', sum(r['raw_equal'] for r in rows), len(rows),
      sum(r['bytes'] for r in rows))
print(json.dumps(rows, sort_keys=True))
