"""Static, offline RE-012 #3927 comparison. Supply two fresh build.py output directories."""
import argparse
import bisect
import csv
import hashlib
import json
import mmap
from pathlib import Path
import re
import runpy
import struct
import subprocess
from build import HERE, WORK, DEBUG, DISPLAY

ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = {0x564a710: ('debug', 0), 0x564ad60: ('display', 0), 0x5a8a880: ('debug', 1)}
READER = HERE.parent / 'RE-007-alt-serde-visitor-links/extract.py'
INV = HERE.parent / 'RE-012-node115-node-runtime-data-inventory/data-inventory.tsv'


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def section_map(m):
    sh = struct.unpack_from('<Q', m, 40)[0]
    count, names = struct.unpack_from('<HH', m, 60)
    rows = [struct.unpack_from('<IIQQQQIIQQ', m, sh + 64*i) for i in range(count)]
    return {m[a:m.find(b'\0', a)].decode(): (s[3], s[4], s[5]) for s in rows
            for a in [rows[names][4] + s[0]]}


def frame(m, sections, va, length):
    h, off, size = sections['.eh_frame_hdr']
    need(h == off and m[h:h+4] == bytes.fromhex('011b033b'), 'header')
    n = struct.unpack_from('<I', m, h+8)[0]
    need(size == 12+8*n, 'index extent')
    pos, = (p for p in range(h+12, h+size, 8) if struct.unpack_from('<i', m, p)[0]+h == va)
    f = h + struct.unpack_from('<i', m, pos+4)[0]
    size, back, start, span = struct.unpack_from('<IIiI', m, f)
    c = f + 4 - back
    base, offset, size_eh = sections['.eh_frame']
    need(base == offset and base <= c < f < f+4+size <= base+size_eh, 'frame bounds')
    need(m[c+4:c+17] == bytes.fromhex('00000000017a5200017810011b'), 'zR pcrel sdata4')
    need((f+8+start, span) == (va, length), 'FDE start/extent')
    return dict(index=hex(pos), cie=hex(c), fde=hex(f), raw=m[f:f+4+size].hex())


def compiled(reader, roots, case):
    crate = DEBUG if case == 'debug' else DISPLAY
    namepart = '..NodeError$u20$as$u20$core..fmt..' + ('Debug' if case == 'debug' else 'Display')
    def select(root):
        return next_one([(p, name) for p in (root/case).glob(f'{crate}.{crate}.*.rcgu.o')
                         for name in reader['functions'](p) if namepart in name])
    (p, name), (q, twin) = map(select, roots)
    need(name == twin and not p.samefile(q) and p.read_bytes() == q.read_bytes(), 'two-build object')
    obj = reader['parse'](p)
    idx, start, code, rows = reader['functions'](p)[name]
    need(start == 0 and obj['data'][idx] == code and obj['names'][idx] == '.text.'+name, 'STT_FUNC')
    refs = {}
    for off, kind, sym, add in rows:
        need(kind in (2, 4, 9) and add == -4 and code[off:off+4] == bytes(4), 'text RELA')
        _, typ, j, val, size = obj['symbols'][sym]
        if j <= 0 or not obj['names'][j].startswith('.rodata'):
            continue
        need(kind == 2 and code[off-3:off] in (b'\x48\x8d\x0d', b'\x48\x8d\x15', b'\x48\x8d\x35'), 'PC32 LEA')
        sec = obj['data'][j]
        need((typ == 3 and val == size == 0) or (typ == 1 and 0 < size <= len(sec)-val), 'extent')
        data = sec[val:val+size] if size else sec
        refs[off] = (j, val, data, typ)
    table, = [a for a, (j, *_) in refs.items() if obj['relocations'].get(j)]
    j, v, raw, _ = refs[table]
    cells = obj['relocations'][j]
    need(code[table+4:table+13] == bytes.fromhex('486304814801c8ffe0'), 'signed indexed dispatch')
    need(raw == bytes(88) and [r[0] for r in cells] == list(range(0, 88, 4)), '22 PC32 cells')
    for at, kind, sym, add in cells:
        need(kind == 2 and obj['symbols'][sym][1:4] == (3, idx, 0)
             and 0 <= add-at < len(code), 'cell does not name owner text')
    meta = dict(object_sha256=sha(p.read_bytes()), symbol=name, text_section=idx,
                sources={f.name: sha(f.read_bytes()) for f in sorted(p.parent.glob('*.rs'))},
                body_sha256=sha(code), text_rela=rows, table_rela=cells)
    return code, refs, table, meta


def next_one(items):
    value, = items
    return value


def locate(ro, base, va, copy, refs, table, cells):
    # Predict from compiler bytes and linked .rodata only. No target code operands.
    offsets = [add-at for at, _, _, add in cells]
    matches = [i*4 for i, x in enumerate(memoryview(ro).cast('i'))
               if base+i*4+x == va+offsets[0] and
               all(base+i*4+v == va+a for v, a in zip(struct.unpack_from('<22i', ro, i*4), offsets))]
    t = base + next_one(matches)
    places = {table: t}
    plain = sorted((j, off, blob) for off, (j, _, blob, typ) in refs.items()
                   if typ == 3 and off != table)
    block = b''.join(b for _, _, b in plain)
    hits = [m.start() for m in re.finditer(re.escape(block), ro)]
    need(len(hits) == (2 if va != 0x564ad60 else 1), 'literal runs')
    cursor = base + hits[copy]
    for _, off, blob in plain:
        places[off] = cursor
        cursor += len(blob)
    for off, (_, _, blob, typ) in refs.items():
        if typ == 1:
            need(ro.count(blob) == 1, 'pooled symbol not unique')
            places[off] = base + ro.index(blob)
    return places


def link(va, t, cells):
    need(len(cells) == 22, 'incomplete switch')
    return b''.join(struct.pack('<i', va+add-(t+at)) for at, _, _, add in cells)


def same(actual, expected):
    need(actual == expected, 'byte mismatch')


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError('accepted corruption')


def equal_bytes(a, b):
    need(len(a) == len(b), 'different lengths')
    return sum(x == y for x, y in zip(a, b))


def compare(m, sections, w, obj, places, blobs, controls):
    va = w['start']
    code, refs, table, meta = obj
    size = len(code)
    fde = frame(m, sections, va, size)
    text, off, extent = sections['.text']
    pos = off + va - text
    native = m[pos:pos+size]
    dis = subprocess.check_output(['objdump', '-dw', '-Mintel', '--no-show-raw-insn',
                                   f'--start-address={va}', f'--stop-address={va+size}',
                                   ROOT/'artifacts/node/115/hl-node'], text=True)
    insns = {int(k, 16): v for k, v in re.findall(r'^ +([0-9a-f]+):\s+(.+)$', dis, re.M)}
    arms = [va+add-at for at, _, _, add in meta['table_rela']]
    need(all(target in insns for target in arms), 'not an instruction boundary')
    need(text <= va and va+size == w['end'] <= text+extent and sha(native) == w['target_body_sha256']
         and w['component'] == 'node-runtime' and not w.get('dependency'), 'registered target')
    s = w['source']
    prior = (ROOT/s['path']).read_bytes()[s['offset']:s['offset']+size]
    need(sha(prior) == s['body_sha256'], 'registered candidate')
    r = w['relocations']
    fields = json.loads((ROOT/r['path']).read_text())
    for k in r['pointer']:
        fields = fields[k]
    residual = {x['offset'] for x in fields}
    kinds = {a: k for a, k, _, _ in meta['text_rela']}
    need(len(residual) == len(fields) and all((x['width'], x['kind'], x['addend']) ==
         (4, kinds[x['offset']], -4) for x in fields), 'residuals must be real fields')
    need(all(prior[a:a+4] == bytes(4) for a in residual), 'unplaced field')
    fixed = bytearray(native)
    for a, _, _, _ in meta['text_rela']:
        fixed[a:a+4] = bytes(4)
    same(fixed, code)
    placed = bytearray(prior)
    xrefs = []
    for a, (j, v, raw, _) in refs.items():
        dest = places[a]
        lea = insns[va+a-3]
        need(lea.startswith('lea ') and f'# {dest:x} ' in lea, 'objdump xref')
        disp = struct.pack('<i', dest-(va+a+4))
        same(native[a:a+4], disp)
        reject(same, native[a:a+4], struct.pack('<i', dest+4-(va+a+4)))
        controls['shifted_lea'] += 1
        if a not in residual:
            same(prior[a:a+4], disp)
        placed[a:a+4] = disp
        built = raw
        if a == table:
            cells = meta['table_rela']
            built = link(va, dest, cells)
            reject(link, va, dest, cells[:-1])
            reject(same, built, link(va, dest+4, cells))
            for i in range(22):
                bad = list(cells)
                at, kind, sym, add = bad[i]
                bad[i] = (at, kind, sym, add+1)
                reject(same, built, link(va, dest, bad))
            controls['table_truncate_shift_or_addend'] += 24
        same(blobs.setdefault(dest, (raw, built)), (raw, built))
        xrefs.append([a, hex(va+a-3), native[a-3:a+4].hex(), j, v, hex(dest), len(built), a in residual])
    left = sorted(residual - refs.keys())
    masked = bytearray(native)
    for a in left:
        masked[a:a+4] = bytes(4)
    same(placed, masked)
    return dict(id=w['id'], va=hex(va), end=hex(va+size), file_offset=hex(pos), frame=fde,
                target_sha256=sha(native), prior_sha256=sha(prior), remaining_fields=left,
                equal_bytes_unlinked_prior_placed=[equal_bytes(b, native) for b in (code, prior, placed)],
                arm_vas=list(map(hex, arms)), xrefs=xrefs)


def registrations(blobs):
    # A historical checkout has no entry. The new shard contains complete
    # relocation-free input objects only. Pin offsets, labels and attribution.
    registry = json.loads((ROOT/'research/data-windows.json').read_bytes())
    path = 'research/data-windows/fp-node-runtime-node-error.json'
    count = registry.get('shards', []).count(path)
    if not count:
        return {}
    raw = (ROOT/path).read_bytes()
    need(count == 1 and sha(raw) == 'f6526adee5de84a4f2f02cb60506b54ecae25afdd97ee6193a6ffb0a71a4a0a1',
         'NodeError shard identity')
    for name in ('records.json', 'unlinked.bin'):
        evidence = HERE/name
        need(registry['evidence_sha256'][evidence.relative_to(ROOT).as_posix()] == sha(evidence.read_bytes()),
             'NodeError evidence pin')
    expected = {}
    for row in json.loads(raw)['data_windows']:
        a, n = row['address'], row['size']
        source, placed = blobs[a]
        need(a not in expected and source == placed and len(source) == n and
             sha(source) == row['target_body_sha256'] == row['source']['body_sha256'], 'NodeError source')
        fields = {k: row[k] for k in ('id', 'target', 'component', 'label', 'section', 'target_body_sha256', 'source_kind')}
        expected[a] = dict(fields, start=a, end=a+n, bytes=n, raw_equal_bytes=n, relocation_bytes=0,
                           non_relocation_bytes=n, equal_non_relocation_bytes=n, raw_equal=True,
                           relocation_qualified=True, non_relocation_difference_offsets=[])
    return expected


def check_catalogue(rows, blobs, expected):
    starts = sorted(blobs)
    need(rows, 'empty data catalogue')
    for row in rows:
        lo, hi = row['start'], row['end']
        need('target_body_sha256' in row and lo < hi, 'catalogue format')
        idx = bisect.bisect_left(starts, hi)
        if idx:
            a = starts[idx-1]
            if a+len(blobs[a][1]) > lo:
                same(json.dumps(row, sort_keys=True), json.dumps(expected.pop(a, None), sort_keys=True))
    need(not expected, 'missing NodeError registrations')


def compare_data(ro, base, blobs, controls):
    held = {}
    with INV.open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            held[int(row['address'], 16)] = row
    raw, unlinked, built = bytearray(), bytearray(), bytearray()
    inventory = {}
    starts = sorted(blobs)
    objects = []
    for a in starts:
        (src, b), r = blobs[a], held[a]
        n = int(r['size'])
        need(r['section'] == '.rodata' and 0 < n <= len(b) and r['status'] == 'open', 'inventory')
        inventory.setdefault(r['scope'], []).append(n)
        objects.append([hex(a), len(raw), len(b), n, r['scope']])
        raw += ro[a-base:a-base+len(b)]
        unlinked += src
        built += b
    same(raw, built)
    for i in range(len(raw)):
        built[i] ^= 1
        reject(same, raw, built)
        built[i] ^= 1
    controls['data_byte'] = len(raw)
    need(all(a+len(blobs[a][1]) <= b for a, b in zip(starts, starts[1:])), 'overlap')
    rows = json.loads((ROOT/'research/catalogue/data-coverage.json').read_bytes())['data_windows']
    check_catalogue(rows, blobs, registrations(blobs))
    return objects, unlinked, built, {k: [len(v), sum(v)] for k, v in inventory.items()}


def run(m, roots):
    need(sha(m) == SHA, 'target digest')
    need(sha(READER.read_bytes()) == '268945b6a846db6d821af9a44e064e729a2954a7d19d40db90531b00d61a8f4d', 'reader')
    reader = runpy.run_path(str(READER))
    builds = {k: compiled(reader, roots, k) for k in ('debug', 'before', 'display')}
    sections = section_map(m)
    base, offset, size = sections['.rodata']
    need(base == offset and base == 0x430400, 'rodata mapping')
    ro = m[offset:offset+size]
    old, new = builds['before'], builds['display']
    same(old[0], new[0])
    for k in ('table_rela', 'text_rela'):
        same(old[3][k], new[3][k])
    misses = {a: b.hex() for a, (_, _, b, _) in old[1].items() if b != new[1][a][2]}
    need(set(misses) == {340, 425} and all(bytes.fromhex(b) not in ro for b in misses.values()), 'baseline')
    registry = json.loads((ROOT/'research/byte-windows/fp-node-runtime.json').read_text())['windows']
    windows, blobs = [], {}
    controls = dict(shifted_lea=0, table_truncate_shift_or_addend=0)
    for va, (case, copy) in VA.items():
        obj = builds[case]
        _, refs, table, meta = obj
        places = locate(ro, base, va, copy, refs, table, meta['table_rela'])
        w, = [w for w in registry if w['start'] == va and w['target'] == 'node115']
        windows.append(compare(m, sections, w, obj, places, blobs, controls))
    objects, raw, data, inventory = compare_data(ro, base, blobs, controls)
    # Same labels, different addresses. A content-only comparison cannot distinguish the twins.
    for a, b in zip(windows[0]['xrefs'], windows[2]['xrefs']):
        if a[5] != b[5] and a[0] != builds['debug'][2]:
            same(blobs[int(a[5], 16)], blobs[int(b[5], 16)])
            wrong = struct.pack('<i', int(b[5], 16)-int(a[1], 16)-7)
            reject(same, bytes.fromhex(a[2])[3:], wrong)
            controls['swapped_debug_label'] = controls.get('swapped_debug_label', 0)+1
    need(controls['swapped_debug_label'] == 21, 'two runs of 21 labels')
    count = sum(len(w['xrefs']) for w in windows)
    gain = sum(x[-1] for w in windows for x in w['xrefs'])
    need((count, gain, len(objects), len(data)) == (73, 43, 70, 1437), 'scope')
    print('RE-012-node115-i3927-pair-b node115', SHA)
    for case, obj in builds.items():
        print(case, 'two ET_REL objects identical', obj[3]['object_sha256'])
    print('Original Display templates absent from .rodata at fields', sorted(misses))
    for w in windows:
        print(w['va'], 'FDE', w['frame']['fde'], 'table', w['xrefs'][0][5],
              'equal text bytes (unlinked, prior, placed)', w['equal_bytes_unlinked_prior_placed'],
              'remaining fields', len(w['remaining_fields']))
    print('PASS', count, 'LEAs,', gain, 'previously residual, 66 PC32 cells,', len(objects), 'objects,',
          len(data), 'unique bytes. Inventory', inventory)
    print('Equal data bytes before and after PC32 placement', equal_bytes(raw, data), len(data))
    print('Rejected controls', controls)
    return {'unlinked.bin': raw, 'placed.bin': data, 'records.json': (json.dumps(dict(
        target_sha256=SHA, builds={k: b[3] for k, b in builds.items()}, baseline_mismatches=misses,
        windows=windows, objects=objects, inventory=inventory, controls=controls,
        unique_bytes=len(data), raw_equal=equal_bytes(raw, data), placed_sha256=sha(data)), indent=1, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roots', nargs=2, type=Path)
    parser.add_argument('--emit', type=Path, help='fresh output directory under work/i3927-pair-b')
    args = parser.parse_args()
    need(not args.roots[0].samefile(args.roots[1]), 'two different build trees required')
    with (ROOT/'artifacts/node/115/hl-node').open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        outputs = run(m, args.roots)
    if args.emit:
        need(args.emit.resolve().is_relative_to(WORK.resolve()), 'scratch only')
        args.emit.mkdir()
        for name, data in outputs.items():
            (args.emit/name).write_bytes(data)
    else:
        for name, data in outputs.items():
            same((HERE/name).read_bytes(), data)
        print('Retained records.json, unlinked.bin and placed.bin reproduced exactly')
