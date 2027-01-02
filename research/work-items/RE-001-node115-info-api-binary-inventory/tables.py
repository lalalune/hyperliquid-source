#!/usr/bin/env python3
"""The five vtables made only of pointers of .data.rel.ro that counted functions use, and that no data window can hold (the registry refuses an object without a
byte outside relocation slots). Each is compared with an object that rustc 1.95.0 emits: same size, and slot by slot the same function.
The sixth such object, the pointer table of the 55 request names, is only read: every slot points at a text `InfoRequest::<name>` of the length that the table of lengths
gives, and that text is a registered equal data window from the build of 0x2ed5280.

  tables.py --write OUT    compile (tables/build.sh OUT BYTES_SRC was run before) and write tables.json
  tables.py --check        compare tables.json with the binary again, with controls

Same function: equal length and every byte outside the relocation fields, or, where only the ThinLTO build of the node harnesses
is equal, a registered raw-equal or relocation-qualified window at that address whose symbol is this function of `bytes`."""
import json, re, struct, sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import features  # noqa: E402

NODE = [(0x6403fc0, 'bytes', 'static_clone', 40, 'static vtable, copy inside bytes'), (0x6404008, 'bytes', 'shared_clone', 40, 'shared vtable'),
        (0x64040c0, 'bytes', 'promotable_odd_clone', 40, 'promotable vtable, odd pointer'), (0x64040e8, 'bytes', 'promotable_even_clone', 40, 'promotable vtable, even pointer'),
        (0x64615e0, 'probe', 'static_clone', 40, 'static vtable, copy in the crate that makes a body from a static text')]
NAMES, LENGTHS, REQUESTS = 0x6460d58, 0x641928, 55  # the texts and lengths that 0x2ed5280 (the name of a request) reads


def masked(body, fields):
    b = bytearray(body)
    for at, n in fields:
        b[at:at + n] = bytes(n)
    return bytes(b).hex()


def compiled(path):
    sys.path.insert(0, str(next(p for p in HERE.parents if (p / 'AGENTS.md').is_file()) / 'research/work-items/RE-015-i3921-functions-r4a-115'))
    import verify as V
    o = V.Obj(path)
    code = {}
    for nm, ty, ndx, val, size in o.syms:
        if ty == 2 and size and 0 < ndx < len(o.sh):
            fields = [[at - val, 8 if k in (1, 24) else 4] for at, k, _, _ in o.rel.get(ndx, []) if val <= at < val + size]
            code[nm] = {'bytes': size, 'fields': fields, 'masked': masked(o.data(ndx)[val:val + size], fields)}
    out = []
    for i, nm in enumerate(o.names):
        if not nm.startswith('.data.rel.ro') or o.sh[i][1] == 8:
            continue
        slots = []
        for at, k, add, sy in sorted(o.rel.get(i, []), key=lambda x: x[0]):
            if not (k == 1):
                raise AssertionError()
            name = o.starts.get((sy[2], sy[3] + add), sy[0] if sy[2] == 0 or sy[1] == 2 else None)
            slots.append({'function': name} | code.get(name, {}) if name else {'text': (sy[2], sy[3] + add)})
        out.append((nm, o.sh[i][5], slots))
    return o, out


def build(out):
    rows, code = [], {}
    for unit in ('bytes', 'probe'):
        for _, _, slots in compiled(Path(out) / (unit + '.o'))[1]:
            code |= {s['function']: s for s in slots if 'bytes' in s}
    for va, unit, first, size, label in NODE:
        o, tables = compiled(Path(out) / (unit + '.o'))
        for nm, n, slots in tables:
            if n != size or len(slots) * 8 != size:
                continue
            if first and slots[0].get('function', '').endswith(first):
                slots = [code[s['function']] for s in slots]
                rows.append({'address': '%#x' % va, 'what': label, 'size': size, 'slots': slots})
                break
        else:
            raise SystemExit('no compiled object for %#x: %s' % (va, [(nm, n, [s.get('function', 'text') for s in ss][:5]) for nm, n, ss in tables]))
    return rows


def windows():
    root = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
    shard = json.loads((root / 'research/byte-windows/dep-vendored-crates-01.json').read_text())
    return {w['start']: w.get('label', '') for w in shard['windows'] if w.get('target') == 'node115' and w.get('comparison_mode') is None}


def compare(im, ends, rows):
    """-> list of (address, slot, reason) where the binary differs"""
    bad, labels = [], windows()
    for r in rows:
        va = int(r['address'], 16)
        if im.read('.data.rel.ro', va, r['size']) != bytes(r['size']) or len(r['slots']) * 8 != r['size']:
            bad.append((r['address'], -1, 'extent'))
        for k, s in enumerate(r['slots']):
            to = im.relative.get(va + 8 * k)
            if to is None:
                bad.append((r['address'], k, 'no relocation'))
            elif to not in ends or not re.search(r'bytes5bytes\d+%sE?' % s['function'].rsplit('bytes', 1)[1].lstrip('0123456789'), labels.get(to, '')) and (
                    ends[to] - to != s['bytes'] or masked(im.read('.text', to, s['bytes']), s['fields']) != s['masked']):
                bad.append((r['address'], k, 'function %#x' % to))
    return bad


def names(im, at=NAMES):
    root = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
    shard = json.loads((root / 'research/data-windows/fp-info-api-data-objects-crate-builds.json').read_text())
    texts, out = {(w['address'], w['size']) for w in shard['data_windows'] if w['section'] == '.rodata'}, []
    for k in range(REQUESTS):
        n, to = struct.unpack('<Q', im.read('.rodata', LENGTHS + 8 * k, 8))[0], im.relative.get(at + 8 * k)
        text = im.read('.rodata', to, n) if to and n < 60 and im.inside('.rodata', to, n) else b''
        if (to, n) in texts and re.fullmatch(rb'InfoRequest::[A-Z][A-Za-z0-9]+', text):
            out.append(text)
    return out


def extents():
    rows, _ = features.scan.load()
    return {r.start: r.end for r in rows}


if __name__ == '__main__':
    im = features.scan.Image()
    if sys.argv[1:2] == ['--write']:
        rows = build(sys.argv[2])
        (HERE / 'tables.json').write_text(json.dumps(rows, indent=1) + '\n')
    elif sys.argv[1:] != ['--check']:
        raise SystemExit(__doc__)
    rows, ends = json.loads((HERE / 'tables.json').read_text()), extents()
    bad = compare(im, ends, rows)
    print('%d vtables, %d slots, %d bytes; differences: %s' % (len(rows), sum(len(r['slots']) for r in rows), sum(r['size'] for r in rows), bad or 'none'))
    print('%d slots of %#x point at %d different names of a request' % (len(names(im)), NAMES, len(set(names(im)))))
    changed = json.loads(json.dumps(rows))
    changed[0]['slots'].reverse()
    if len(compare(im, ends, changed)) < 3 or len(names(im, NAMES + 8)) > 10:
        raise SystemExit('control failed')
    print('control: a reversed vtable and a table read one slot off are found')
    raise SystemExit(bool(bad) or len(set(names(im))) != REQUESTS)
