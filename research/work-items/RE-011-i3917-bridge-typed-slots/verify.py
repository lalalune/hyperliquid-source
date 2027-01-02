"""Check source-to-slot edges in real Rust objects, with no target execution."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOOKUP, REGISTRY, MODE = 0x154ad50, 0x154d390, 0x1568de0
DROP, DEBUG, DISPLAY = 0x44e0810, 0x46ef6d0, 0x46ef710
CACHE, ARGS, VTABLE = 0x64f0108, 0x64f01c0, 0x648c5f8
EXTENTS = {LOOKUP: (589, 16), REGISTRY: (5594, 90), MODE: (2364, 54),
           DROP: (842, 16), DEBUG: (58, 3), DISPLAY: (14879, 596)}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(image, section, va, size):
    start = image._offset(section, va)
    image._offset(section, va + size - 1)
    return image.data[start:start + size]


def displacement(code, offset):
    return struct.unpack_from('<i', code, offset)[0]


def symbol(obj, index):
    name, _, section, value, _ = obj.syms[index]
    return obj.text(name) or obj.section_name(section), section, value


def functions(paths):
    for path in sorted(paths):
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if not offset and size == len(obj.section(section)):
                for name in names:
                    yield name, obj, section


def find(rows, *parts):
    if len(parts) == 1:
        found = [row for row in rows if row[0] == parts[0]]
    else:
        found = [row for row in rows if all(x in row[0] for x in parts)]
    need(len(found) == 1, f'expected one {parts}, got {len(found)}')
    return found[0]


def compare(image, va, row):
    name, obj, section = row
    body = obj.section(section)
    size, count = EXTENTS[va]
    need(len(body) == size == image.frame(va)['range'], f'extent {va:#x}')
    target = image.body(va, size)
    mask = set()
    fields = []
    for off, (kind, idx, add) in sorted(obj.relocations(section).items()):
        need(kind in (2, 4, 9) and 0 <= off <= size - 4, 'field type or extent')
        mask.update(range(off, off + 4))
        fields.append([off, kind, add])
    need(len(fields) == count and len(mask) == 4 * count, 'relocation count or overlap')
    diff = [i for i, (x, y) in enumerate(zip(body, target)) if x != y]
    need(set(diff) <= mask, f'non-field difference at {va:#x}')
    return dict(symbol=name, address=hex(va), size=size, unlinked_sha256=digest(body),
                target_sha256=digest(target), differences=diff, fields=fields)


def slot(image, obj, section, va, size, pointers):
    data = obj.section(section)
    need(len(data) == size and obj.sh[section][8] >= 8, 'extent or alignment')
    segment = '.data.rel.ro' if va == VTABLE else '.data'
    need(data == read(image, segment, va, size), 'static bytes')
    rel = obj.relocations(section)
    need(set(rel) == set(pointers), 'pointer positions')
    edges = []
    for off, (name, addr) in pointers.items():
        kind, idx, add = rel[off]
        dest, _, value = symbol(obj, idx)
        need(kind == 1 and add + value == 0 and dest.removeprefix('.text.') == name,
             'compiled pointee')
        need(image.slots[va + off] == hex(addr), 'dynamic pointee')
        edges.append([hex(va + off), hex(addr), name])
    return dict(address=hex(va), data=data.hex(), edges=edges)


def lazy(image, row, va, suffix, cell, size, pointer, count):
    _, obj, section = row
    target = image.body(va, EXTENTS[va][0])
    uses = []
    sections = set()
    for off, (kind, idx, add) in sorted(obj.relocations(section).items()):
        name, sec, value = symbol(obj, idx)
        if not name.endswith(suffix):
            continue
        need(kind == 2 and sec and va + off + displacement(target, off) - add - value == cell,
             'reader base')
        uses.append([off, value + add + 4])
        sections.add(sec)
    need(len(uses) == count and len(sections) == 1, 'reader count')
    return dict(slot(image, obj, sections.pop(), cell, size, {0: pointer}), uses=uses)


def tables(image, row, va, base, starts, cells):
    _, obj, section = row
    code = image.body(va, EXTENTS[va][0])
    uses = {}
    for off, (kind, idx, add) in obj.relocations(section).items():
        _, sec, value = symbol(obj, idx)
        if kind == 2 and sec and obj.section_name(sec).startswith('.rodata._R'):
            origin = value + add + 4
            need(va + off + 4 + displacement(code, off) == base + origin, 'table address')
            uses[origin] = sec
    need(sorted(uses) == starts and len(set(uses.values())) == 1, 'table starts')
    sec = uses[0]
    need(obj.section(sec) == bytes(cells * 4), 'table bytes')
    rel = obj.relocations(sec)
    need(sorted(rel) == list(range(0, cells * 4, 4)), 'table indices')
    target = read(image, '.rodata', base, cells * 4)
    offsets = []
    for pos, (kind, idx, add) in sorted(rel.items()):
        _, text, value = symbol(obj, idx)
        first = max(x for x in starts if x <= pos)
        dest = value + add - (pos - first)
        need(kind == 2 and text == section and 0 <= dest < len(code), 'table destination')
        need(base + first + displacement(target, pos) == va + dest, f'table case {pos//4}')
        offsets.append(dest)
    return offsets


def measure(image, out):
    deps = 'target/x86_64-unknown-linux-gnu/release/deps'
    cache = out / 'cache' / deps / 'libarb_probe.so.objs'
    error = out / 'error' / deps / 'libbridge_error.so.objs'
    sources = list(functions([*sorted(cache.glob('arb_probe.arb_probe*.o')), *sorted(cache.glob('arb_probe.base-*.o'))]))
    errors = list(functions(sorted(error.glob('bridge_error.bridge_error*.o'))))
    display = list(functions(sorted((out / 'display' / deps).glob('bridge_error-*.o'))))
    rows = {LOOKUP: find(sources, 'lookup_cached_bridge_address'),
            REGISTRY: find(sources, 'contract_addresses'),
            MODE: find(sources, 'build_mode', 'argument_summary'),
            DROP: find(errors, 'drop_in_placeNtC', '12bridge_error5Error'),
            DEBUG: find(errors, '12bridge_errorNtB5_5Error', '5Debug3fmt'),
            DISPLAY: find(display, '12bridge_errorNtB5_5Error', '7Display3fmt')}
    bodies = [compare(image, va, row) for va, row in rows.items()]
    a = lazy(image, rows[LOOKUP], LOOKUP, '5CACHE', CACHE, 40, (rows[REGISTRY][0], REGISTRY), 11)
    b = lazy(image, rows[REGISTRY], REGISTRY, '9ARGUMENTS', ARGS, 32, (rows[MODE][0], MODE), 5)
    _, obj, func = find(errors, 'erased')
    (rel,) = obj.relocations(func).values()
    need(rel[0] == 2, "vtable operand")
    _, vt, value = symbol(obj, rel[1])
    off = value + rel[2]
    need(off + 4 == 0, 'vtable base')
    c = slot(image, obj, vt, VTABLE, 32, {0: (rows[DROP][0], DROP), 24: (rows[DEBUG][0], DEBUG)})
    return dict(target=SHA, bodies=bodies, slots=[a, b, c],
                drop_offsets=tables(image, rows[DROP], DROP, 0x7cfc80, [0, 624, 728, 872], 225),
                display_offsets=tables(image, rows[DISPLAY], DISPLAY, 0x7d8c1c, [0], 418))


def controls(image, out):
    # Preserve the authenticated file. Change only the in-memory slot map
    # or a private bytearray backing the analysis image, one defect per run.
    def reject(reason):
        try:
            measure(image, out)
        except ValueError as exc:
            need(str(exc).startswith(reason), f'unexpected failure: {exc}')
        else:
            raise ValueError(f'accepted change to {reason}')

    for addr in (CACHE, ARGS, VTABLE, VTABLE + 24):
        before = image.slots[addr]
        image.slots[addr] = hex(int(before, 16) + 1)
        try:
            reject('dynamic pointee')
        finally:
            image.slots[addr] = before
    original = image.data
    image.data = bytearray(original)
    try:
        for section, va, reason in (
                ('.text', LOOKUP + 17, 'reader base'),
                ('.text', REGISTRY + 2036, 'reader base'),
                ('.data.rel.ro', VTABLE + 8, 'static bytes'),
                ('.data', ARGS + 24, 'static bytes'),
                ('.rodata', 0x7cfc80, 'table case'),
                ('.rodata', 0x7d8c1c + 4 * 158, 'table case'),
                ('.text', DEBUG, 'non-field difference')):
            at = image._offset(section, va)
            image.data[at] ^= 1
            reject(reason)
            image.data[at] ^= 1
    finally:
        image.data = original
    print('Rejected 11/11 single changes to pointers, readers, layout, tables and code')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('objects', type=Path)
    p.add_argument('--self-test', action='store_true')
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    image = unwind.load_target()
    need(digest(image.data) == SHA, 'wrong target')
    result = measure(image, args.objects)
    path = HERE / 'records.json'
    if args.write:
        path.write_text(json.dumps(result, separators=(',', ':')) + '\n')
    need(result == json.loads(path.read_text()), 'record drift')
    if args.self_test:
        controls(image, args.objects)
    print('#115', SHA)
    for r in result['bodies']:
        print(r['address'], r['size'], 'bytes,', len(r['fields']), 'fields,',
              len(r['differences']), 'raw differences, 0 outside fields')
    print('16 static uses, 4 dynamic slots, 225 drop and 418 Display offsets verified')


if __name__ == '__main__':
    main()
