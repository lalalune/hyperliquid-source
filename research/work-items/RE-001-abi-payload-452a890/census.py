"""RE-001 #3914. Payload formatting and cleanup on the L1 panic edge."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location('frames', PACKETS/'RE-001-abi-frames-38d3880/verify.py')
frames = importlib.util.module_from_spec(spec)
spec.loader.exec_module(frames)
m, require, digest = frames.m, frames.require, frames.digest
WINDOW_PREFIX = 'node115-i3914-panic-payload-'
START, SIZE = 0x452a890, 541
DROP = 0x45350a0
GOT = {0x64df498: (0x141e264, 'raw_vec12handle_error'),
       0x64df480: (0x6355830, '_rjem_malloc'),
       0x64df4a0: (0x635de30, '_rjem_sdallocx'),
       0x64df4c0: (0x1680cab, 'panic_in_cleanup')}


def unwind(img, addr, personality):
    f = img.extent(addr, SIZE)
    cie, fde = (bytes.fromhex(f[k+'_hex']) for k in ('cie', 'fde'))
    slot = m.dest(cie, f['cie'], 19)-4
    require(img.relative[slot] == personality and fde[16] == 4, 'personality')
    table = img.read(f['lsda'], 76)
    require(table[:5] == bytes.fromhex('ff9b490142') and table[71:] == bytes.fromhex('7f00000000'),
            'LSDA format')
    bounds, _ = frames.decode(img.read(addr, SIZE), addr)
    rows, pos, last = [], 5, 0
    while pos < 71:
        row = []
        for _ in range(4):
            value, shift = 0, 0
            while True:
                require(pos < 71 and shift < 21, 'site ULEB')
                byte = table[pos]
                pos += 1
                value |= (byte & 127) << shift
                if byte < 128:
                    break
                shift += 7
            row.append(value)
        start, count, pad, action = row
        last_end = start + count
        require(start >= last and count and {start, last_end, pad} <= bounds and
                pad < SIZE and action in (0, 1) and (pad or not action), 'exception site')
        rows.append(row)
        last = last_end
    f.update(slot=slot, personality=personality, table_hex=table.hex(), sites=rows)
    return f, (cie[:19]+cie[23:], fde[12:17]+fde[21:], table)


def function(img, span, name='payload7message17'):
    syms = img.elf.get_section_by_name('.symtab')
    symbols = [s for s in syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC']
    funcs = {s['st_value']: s for s in symbols}
    matches = [s for s in symbols if name in s.name]
    require(len(matches) == 1, 'symbol match')
    y = matches[0]['st_value']
    require(matches[0]['st_size'] == span, 'symbol')
    img.extent(y, span)
    return y, syms, funcs


def chain(n, l, syms, funcs, rels, edges, pers):
    """Follow the packed reader, tuple error and their shared library code in this link."""
    spec = importlib.util.spec_from_file_location('errors', PACKETS/'RE-001-abi-error-3897e00/census.py')
    errors = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(errors)
    targets = {0x392c7a0: (529, 'PackedSeqToken', 0), 0x3897e00: (1182, 'invalid_tuple17', 69),
               0x3897760: (119, '9as_offset17', 0), 0x38f9750: (213, 'errors..Error', 11),
               0x4592620: (372, 'const_hex12encode_inner', 17)}
    rows = []
    for x, (size, tag, length) in targets.items():
        y = edges[x]
        require(tag in funcs[y].name and funcs[y]['st_size'] == size, 'chain symbol')
        tf, t = frames.trees.unwind(n, x, size, length, 0x5cad7b0 if length else 0)
        sf, s = frames.trees.unwind(l, y, size, 16 if x == 0x4592620 else length,
                                    pers if length else 0)
        require(frames.same(t[:2], s[:2]), 'chain CFA')
        if x == 0x4592620:
            require(t[2].hex() == 'ffff011100860100008601bd01d60200c302310000' and
                    s[2].hex() == 'ffff011000bd020000bd0206d60200c302310000', 'hex LSDA difference')
        else:
            require(frames.same(t, s), 'chain unwind')
        a, b = n.read(x, size), l.read(y, size)
        bounds, left = frames.decode(a, x)
        other, right = frames.decode(b, y)
        require(bounds == other and left.keys() == right.keys(), 'chain boundaries')
        entries = [r for r in rels if y <= r['r_offset'] < y+size]
        fields = []
        for i, z in zip(left, entries, strict=True):
            off, op, u = left[i]
            v = right[i][2]
            kind, add = z['r_info_type'], z['r_addend']
            sym = syms.get_symbol(z['r_info_sym'])
            require(i == z['r_offset']-y and right[i][:2] == (off, op), 'chain field')
            field = dict(offset=i, width=4, kind=kind, addend=add, symbol=sym.name, target=u, linked=v)
            require(edges.setdefault(u, v) == v, 'chain split')
            if kind == 4 and u != m.PLT:
                require(v == sym['st_value']+add+4 and u in n.index and v in funcs, 'chain call')
                field['callee'] = funcs[v].name
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == '_Unwind_Resume', 'chain resume')
                m.primary.resume(n, u)
                m.primary.resume(l, v)
            elif kind == 9:
                require(add == -4, 'chain GOT addend')
                if u in errors.IMPORTS:
                    for img, slot in ((n, u), (l, v)):
                        frames.trees.filt.imported(img, slot, errors.IMPORTS[u])
                else:
                    require(l.relative[v] == sym['st_value'], 'chain GOT')
                    field['values'] = [n.relative[u], l.relative[v]]
                    if u in errors.GOT:
                        addr, role = errors.GOT[u]
                        require(n.relative[u] == addr and role in sym.name, 'chain GOT role')
            else:
                require(kind == 2 and v == sym['st_value']+add+4, 'chain PC32')
                if u in errors.LOCATIONS:
                    field['locations'] = [errors.location(img, addr, *errors.LOCATIONS[u])
                                          for img, addr in ((n, u), (l, v))]
                else:
                    literals = {**errors.DATA, 0x79ec09: b'offset (usize)',
                                0x455d40: b'0123456789abcdef', 0x4503b0: bytes([15])*16}
                    data = literals[u]
                    require(n.read(u, len(data)) == l.read(v, len(data)) == data, 'chain literal')
                    field['literal'] = data.hex()
            fields.append(field)
        result = frames.compare(b, a, fields)
        require(result['relocation_qualified'], f'chain code {x:x}')
        rows.append(dict(start=x, linked=y, symbol=funcs[y].name, comparison=result, body=b.hex(),
                         target_frame=tf, source_frame=sf, fields=fields, unwind_equal=frames.same(t, s)))
    return rows


def measure(n, folder, joined=None):
    ctl = m.Image(folder/'control')
    old, _, _ = function(ctl, 507)
    l = m.Image((joined or folder)/'probe')
    y, syms, funcs = function(l, SIZE, '13panic_message17' if joined else 'payload7message17')
    pers, = [v for v, f in funcs.items() if f.name == 'rust_eh_personality']
    rels = sorted(l.elf.get_section_by_name('.rela.text').iter_relocations(), key=lambda z:z['r_offset'])
    rows, helpers, pairs = [], {}, [(START, y, SIZE)]
    for x, linked, size in pairs:
        require(funcs[linked]['st_size'] == size, 'symbol extent')
        if x == START:
            tf, t = unwind(n, x, 0x5cad7b0)
            sf, s = unwind(l, linked, pers)
        else:
            tf, t = frames.trees.unwind(n, x, size, 8, 0x5cad7b0)
            sf, s = frames.trees.unwind(l, linked, size, 8, pers)
        require(frames.same(t, s), 'frame')
        a, b = n.read(x, size), l.read(linked, size)
        bounds, left = frames.decode(a, x)
        other, right = frames.decode(b, linked)
        require(bounds == other and left.keys() == right.keys(), 'boundaries')
        inventory = [r for r in rels if linked <= r['r_offset'] < linked+size]
        fields = []
        for i, r in zip(left, inventory, strict=True):
            off, op, u = left[i]
            v = right[i][2]
            kind, add = r['r_info_type'], r['r_addend']
            require(off == right[i][0] and op == right[i][1] and i == r['r_offset']-linked, 'instruction')
            sym = syms.get_symbol(r['r_info_sym'])
            field = dict(offset=i, width=4, kind=kind, addend=add, symbol=sym.name,
                         base=sym['st_value'], target=u, linked=v)
            if u in (0x4503e0, 0x454c30):
                require(kind == 2 and op == 'pcmpeqb' and v == sym['st_value']+add+4 and
                        n.read(u, 16) == l.read(v, 16), 'Any type ID')
                field['literal'] = n.read(u, 16).hex()
            elif u in GOT:
                addr, tag = GOT[u]
                require(kind == 9 and add == -4 and tag in sym.name and n.relative[u] == addr
                        and l.relative[v] == sym['st_value'], 'GOT')
                require(helpers.setdefault(addr, l.relative[v]) == l.relative[v], 'GOT split')
                field['values'] = [addr, l.relative[v]]
            elif u == 0x64df508:
                require(kind == 9 and add == -4 and sym.name == 'memcpy', 'memcpy')
                for img, slot in ((n, u), (l, v)):
                    frames.trees.filt.imported(img, slot, 'memcpy')
            elif u == m.PLT:
                require(kind == 4 and add == -4 and sym.name == '_Unwind_Resume', 'PLT')
                m.primary.resume(n, u)
                m.primary.resume(l, v)
            else:
                require(u == DROP and kind == 4 and v == sym['st_value']+add+4 and
                        'drop_in_place$LT$alloc..boxed..Box$LT$dyn$u20$core..any..Any' in funcs[v].name,
                        'payload drop')
                if len(pairs) == 1:
                    pairs.append((u, v, 130))
                require(pairs[1] == (u, v, 130), 'drop split')
            fields.append(field)
        result = frames.compare(b, a, fields)
        require(result['relocation_qualified'], 'body')
        for j in range(len(fields)):
            require(not frames.compare(b, a, fields[:j]+fields[j+1:])['relocation_qualified'], 'omission')
        rows.append(dict(start=x, end=x+size, linked=linked, symbol=funcs[linked].name,
                         target_hash=digest(a), source_body_sha256=digest(b), source_offset=0,
                         body=b.hex(), comparison=result, relocations=fields, target_frame=tf,
                         source_frame=sf, rejected=frames.trees.controls(a, b, x, linked, fields)))
    require(len(rows) == 2, 'missing drop')
    doc = dict(records=rows[:1], cleanup=rows[1], target_sha256=frames.abi.TARGET_SHA,
                text_sha256=digest(l.elf.get_section_by_name('.text').data()),
                helpers=frames.helper_rows(n, l, funcs, rels, helpers),
                control=dict(start=old, body=ctl.read(old, 507).hex()))


    if joined:
        d, = [v for v, sym in funcs.items() if '9d_38d349017' in sym.name]
        x = 0x38d3490
        require(funcs[d]['st_size'] == 999, 'caller symbol')
        a, b = n.read(x, 999), l.read(d, 999)
        bounds, left = frames.decode(a, x)
        other, right = frames.decode(b, d)
        require(bounds == other and left.keys() == right.keys(), 'caller instructions')
        tf, t = frames.frame(n, x, 999, 0x5cad7b0, bounds)
        sf, s = frames.frame(l, d, 999, pers, other)
        require(frames.same(t, s), 'caller frame')
        inventory = [r for r in rels if d <= r['r_offset'] < d+999]
        prev = json.loads((PACKETS/'RE-001-abi-string-38d3490/census.json').read_text())['records'][0]
        fields = []
        for i, z, expected in zip(left, inventory, prev['relocations'], strict=True):
            off, op, u = left[i]
            v = right[i][2]
            kind, add = z['r_info_type'], z['r_addend']
            require(i == z['r_offset']-d == expected['offset'] and right[i][:2] == (off, op)
                    and u == expected['target'] and kind == expected['kind'], 'caller field')
            if u == START:
                base = syms.get_symbol(z['r_info_sym'])['st_value']
                require(off == 0x39c and op == 'call' and kind == 4 and
                        base+add+4 == v == y, 'joined edge')
            fields.append(dict(offset=i, width=4, kind=kind, addend=add, target=u, linked=v))
        result = frames.compare(b, a, fields)
        require(result['relocation_qualified'] and sum(f['target'] == START for f in fields) == 1, 'caller')
        err, = [f['linked'] for f in fields if f['target'] == 0x3897e00]
        doc['decoder'] = dict(start=x, linked=d, body=b.hex(), comparison=result, fields=fields,
                              frame=sf, error_length=funcs[err]['st_size'])
        edges = {f['target']: f['linked'] for f in fields}
        doc['chain'] = chain(n, l, syms, funcs, rels, edges, pers)
        del doc['control']
    return doc


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require(row['start'] == START and row['end'] == START+SIZE and len(row['relocations']) == 18 and
            row['comparison']['relocation_qualified'] and row['source_body_sha256'] == bodies_sha, 'payload')
    base = HERE.relative_to(ROOT).as_posix()
    binary, evidence = base+'/bodies.bin', base+'/census.json'
    window = dict(id=WINDOW_PREFIX+'452a890', component='foundation',
                  target='node115', label='Boxed panic payload to owned string (0x452a890)',
                  start=START, end=START+SIZE, target_body_sha256=row['target_hash'],
                  source=dict(path=binary,encoding='binary',offset=0,length=SIZE,body_sha256=bodies_sha),
                  source_kind='Independent Rust, rustc 1.95.0 ThinLTO',
                  boundary_basis='Complete node and rebuilt FDEs, STT_FUNC and eighteen checked .rela.text fields',
                  evidence=evidence, relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={binary:bodies_sha,evidence:census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('joined', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    n = m.Image(frames.abi.TARGET)
    n.index = {f["start"]: f for f in n.fdes}
    require(digest(n.data) == frames.abi.TARGET_SHA, 'target')
    doc = measure(n, args.folder/'a')
    require(doc == measure(n, args.folder/'b'), 'repeat')
    doc['integrated'] = measure(n, args.folder/'a', args.joined/'a')
    require(doc['integrated'] == measure(n, args.folder/'b', args.joined/'b'), 'repeat joint link')
    n.extent(0x38d3490, 999)
    code = n.read(0x38d3490, 999)
    _, refs = frames.decode(code, 0x38d3490)
    site, = [off+0x38d3490 for off, op, dest in refs.values() if op == 'call' and dest == START]
    require(site == 0x38d382c, 'panic edge')
    doc['caller'] = dict(start=0x38d3490, sha256=digest(code), site=site, call_hex=n.read(site, 5).hex())
    r, = doc['records']
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()),
                       ('bodies.bin', bytes.fromhex(r['body']))]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'replay')
    print('node115', doc['target_sha256'], 'two links', doc['text_sha256'])
    print('0x38d382c -> 0x452a890, borrowing control', len(doc['control']['body'])//2)
    for row in [r, doc['cleanup']]:
        c = row['comparison']
        print(hex(row['start']), hex(row['linked']), c['raw_equal_bytes'], 'raw of', c['bytes'],
              c['non_relocation_bytes'], 'outside', len(row['relocations']), 'fields', row['rejected'])
    joint = doc['integrated']
    print('joined decoder', hex(joint['decoder']['linked']), 'payload', hex(joint['records'][0]['linked']),
          'tuple error length', joint['decoder']['error_length'])
    for item in joint['chain']:
        result = item['comparison']
        print('joint', hex(item['start']), hex(item['linked']), result['raw_equal_bytes'],
              'raw of', result['bytes'], result['non_relocation_bytes'], 'outside', len(item['fields']), 'fields')
    for f in r['relocations']:
        print(hex(f['offset']), f['kind'], hex(f['target']), hex(f['linked']), f.get('literal', f['symbol']) or 'boxed payload drop')


if __name__ == '__main__':
    main()
