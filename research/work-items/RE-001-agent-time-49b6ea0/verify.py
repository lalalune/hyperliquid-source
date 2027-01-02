"""RE-001 #3914. Resolve the nested pending-removal set at ELF VA 0x49b6ea0."""
import io
import json
import runpy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-agent-seq-180fd00')
from check import c, edge, fde_extents, helper, imports, objects, relocs, resolve, sha, unwind

helper_frame = runpy.run_path(str(HERE.parent/'RE-001-agent-pending-3029af0/verify.py'))['helper_frame']
SET, PAIR = 0x49b6ea0, 0x4bc9c30
LOCS = {0x649a3a8: (621, 17), 0x649a3c0: (569, 17),
        0x649a3d8: (574, 61), 0x649a3f0: (588, 17)}
WRAPPERS = {0x57d6550: (b'Address', 0x47c3d50), 0x4e36ad0: (b'Time', 0x47ca760)}


def destination(a, b, x):
    return a+x+4+struct.unpack_from('<i', b, x)[0]


def find(objs, kind):
    [item] = [(o, f) for o in objs for f in o.funcs
              if 'BTreeSet' in f[0] and 'any_inner' in f[0] and kind in f[0]
              and len(f[1]) > 2500]
    return item


def owner(objs, g):
    return next(o for o in objs if any(fn is g for fn in o.funcs))


def data(t, obj, s, add, y):
    i, p, _ = obj.referent(s, add+4)
    b = obj.bytes(i)
    if y in LOCS:
        n, line, col = struct.unpack('<QII', t.read(y+8, 16))
        size, l, k = struct.unpack_from('<QII', b, p+8)
        if not ((l, k) == (line, col) == LOCS[y]):
            raise AssertionError()
        kind, sym, at = obj.relocs[i][p]
        if not (kind == 1):
            raise AssertionError()
        suffix = b'src/decode.rs'
        if not (t.read(t.rel[y], n).endswith(b'rmp-serde/'+suffix)):
            raise AssertionError()
        if not (obj.bytes(sym['st_shndx'])[at:at+size].endswith(suffix)):
            raise AssertionError()
        return [line, col]
    if y == 0x6497718:
        text = b'failed to fill whole buffer'
        kind, sym, at = obj.relocs[i][p]
        if not (kind == 1 and t.read(t.rel[y], len(text)) == text):
            raise AssertionError()
        if not (obj.bytes(sym['st_shndx'])[at:at+len(text)] == text):
            raise AssertionError()
        if not (b[p+8:p+16] == t.read(y+8, 8) == struct.pack('<Q', len(text))):
            raise AssertionError()
        return text.decode()
    if y == 0x6497fc8:
        if not (b[p:p+24] == t.read(y, 24) == struct.pack('<QQQ', 0, 0, 1)):
            raise AssertionError()
        kind, sym, at = obj.relocs[i][p+24]
        if not (kind == 1 and at == 0 and t.rel[y+24] == 0x5941c90):
            raise AssertionError()
        fn = c.demangle([sym.name])[0]
        if not ('TupleVisitor' in fn):
            raise AssertionError()
        return [fn, hex(t.rel[y+24])]
    if not (y in (0x8563e8, 0x85676c, 0x8567b4)):
        raise AssertionError()
    return 'jump table'


def compare(t, frames, objs, pair, a, n):
    obj, fn = pair
    body = fn[1]
    if not (frames[a]['end'] == t.fde[a] == a+n and len(body) == n):
        raise AssertionError()
    target, rows = t.read(a, n), relocs(fn)
    result = c.byte_progress.compare(body, target, rows)
    if not (result['relocation_qualified']):
        raise AssertionError()
    counts, bad, _ = c.operand_check(t, obj, fn, a)
    if not (not bad and counts['jump-table'] == (3 if a == SET else 2)):
        raise AssertionError()
    frame = unwind(t, obj, fn, frames[a])
    if not (frame['extra_source_nops'] == 0):
        raise AssertionError()
    return dict(result, operands=counts, frame=frame, symbol=c.demangle([fn[0]])[0],
                source_sha256=sha(body), target_sha256=sha(target), relocations=rows)


def ordering(t):
    # Check the target comparison order independently of the rebuilt insertion.
    a = 0x51d37f0
    if not (t.fde[a] == 0x51d3a67):
        raise AssertionError()
    elf = c.ELFFile(io.BytesIO(t.raw))
    tab = elf.get_section_by_name('.rela.dyn')
    slot = destination(a, t.read(a, 631), 0x51d3839-a)
    if not (slot == 0x64dfb50):
        raise AssertionError()
    [r] = [r for r in tab.iter_relocations() if r['r_offset'] == slot]
    if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym']).name == 'memcmp'):
        raise AssertionError()
    parts = {
        0x51d381e: '418b461489442414418b461889442410418b461c8944240c4c8b25',
        0x51d3869: '4b8d342fba140000004c89f741ffd4',
        0x51d3884: '85d27548',
        0x51d3888: '438b442f14394424140f9cc10f9fc07537',
        0x51d3899: '438b4c2f188b54241039ca0f97c01c0039ca7513',
        0x51d38ad: '8b44240c433b442f1c0f97c01c00',
        0x51d38c3: '4983c520',
    }
    for va, text in parts.items():
        if not (t.read(va, len(text)//2).hex() == text):
            raise AssertionError(hex(va))
    return {hex(va): text for va, text in parts.items()}


def insertion(t, frames, root):
    objs = [c.Obj(p) for p in sorted((root/'remember').glob('key_bin.libkey.*rcgu.o.rcgu.o'))]
    [(o, f)] = [(o, f) for o in objs for f in o.funcs
                if 'BTreeMap' in f[0] and c.demangle([f[0]])[0].endswith('>>::insert')
                and 'BTreeMap<' in c.demangle([f[0]])[0] and len(f[1]) > 1]
    a = 0x51d37f0
    if not ('BTreeMap<(alt_state_decode::Address, alt_state_decode::Time),' in c.demangle([f[0]])[0]):
        raise AssertionError()
    body, rows = f[1], relocs(f)
    if not (len(body) == t.fde[a]-a == frames[a]['end']-a == 631):
        raise AssertionError()
    target = t.read(a, 631)
    result = c.byte_progress.compare(body, target, rows)
    if not (result['relocation_qualified'] and result['non_relocation_bytes'] == 603):
        raise AssertionError()
    if not (not c.operand_check(t, o, f, a)[1]):
        raise AssertionError()
    frame = helper_frame(t, o, f, frames[a])
    if not (not frame['lsda_hex'] and not frame['extra_source_nops']):
        raise AssertionError()
    refs = [(73, 9, 0x64dfb50), (449, 4, 0x4c8d9d0), (470, 9, 0x64df480),
            (602, 9, 0x64df490), (609, 2, 0x4585c0), (616, 2, 0x649a4b0),
            (627, 9, 0x64df730)]
    slots = {470: (0x6355830, '_rjem_malloc'), 602: (0x141e251, 'alloc::alloc::handle_alloc_error'),
             627: (0x1680e60, 'core::panicking::panic')}
    for (x,k,s,d), (off,kind,y) in zip(f[2], refs, strict=True):
        if not ((x,k,d) == (off,kind,-4) and destination(a, target, x) == y):
            raise AssertionError()
        if x == 73:
            if not (s.name == 'memcmp'):
                raise AssertionError()
        elif k == 9:
            if not ((t.rel[y], c.demangle([s.name])[0]) == slots[x]):
                raise AssertionError()
        elif k == 4:
            edge(t, a, a+x-1, y)
            g = resolve(objs, o, s)
            h = owner(objs, g)
            sub = helper(t, y, g)
            if not (sub['relocation_qualified'] and sub['target_size'] == 2499):
                raise AssertionError()
            if not ('insert_recursing' in sub['symbol'] and not c.operand_check(t,h,g,y)[1]):
                raise AssertionError()
            sub.update(frame=helper_frame(t,h,g,frames[y]), relocations=relocs(g))
        else:
            [(h, sym)] = [(h, sym) for h in objs for sym in h.st.iter_symbols()
                          if sym.name == s.name and sym['st_shndx'] != 'SHN_UNDEF']
            i, start, n = h.referent(sym, 0)
            b = h.bytes(i)[start:start+n]
            if x == 609:
                if not (b == t.read(y,n) == b'assertion failed: idx < CAPACITY'):
                    raise AssertionError()
            else:
                if not (b[8:] == t.read(y+8,16) == struct.pack('<QII',91,670,9)):
                    raise AssertionError()
                k2, path, pos = h.relocs[i][start]
                if not (k2 == 1):
                    raise AssertionError()
                file = t.read(t.rel[y],91)
                if not (file.endswith(b'/alloc/src/collections/btree/node.rs')):
                    raise AssertionError()
                if not (h.bytes(path['st_shndx'])[pos:pos+91] == file):
                    raise AssertionError()
        changed = bytearray(target)
        changed[x] ^= 1
        if not (c.byte_progress.compare(body, changed, rows)['relocation_qualified']):
            raise AssertionError()
        if not (destination(a, changed, x) != y):
            raise AssertionError()
    for x in (0, 0x51d386e-a, 0x51d3892-a, 0x51d38c6-a, 448):
        changed = bytearray(body)
        changed[x] ^= 1
        if not (not c.byte_progress.compare(changed, target, rows)['relocation_qualified']):
            raise AssertionError()
    w = dict(start=a, end=t.fde[a], offset=5352, dependency='rust-alloc', component='l1-shared',
             symbol='alloc BTreeMap insert for pending (Address, Time) set',
             body_sha256=sha(body), target_body_sha256=sha(target), relocations=rows,
             raw_equal_bytes=result['raw_equal_bytes'])
    return w, body, dict(result, frame=frame, fields=refs, slots=slots, recursive=sub,
                         symbol=c.demangle([f[0]])[0])


def build(t, frames, root):
    objs = objects(root/'localtime')
    obj, fn = find(objs, 'SeqVisitor')
    caller, parent = find(objs, 'TupleVisitor')
    record = compare(t, frames, objs, (obj, fn), SET, 5352)
    pair = compare(t, frames, objs, (caller, parent), PAIR, 2994)
    if not ('BTreeSet<(alt_state_decode::Address, seq::Time)>' in pair['symbol']):
        raise AssertionError()
    [sym] = [s for x,k,s,d in parent[2] if x == 1223 and k == 4 and d == -4]
    if not (resolve(objs, caller, sym) is fn):
        raise AssertionError()
    links = []
    for a, site, y in [(0x4a92560, 0x4a9291d, 0x4adde80),
                       (0x4adde80, 0x4ade069, 0x4ed9ac0),
                       (0x4ed9ac0, 0x4ed9bd1, PAIR), (PAIR, 0x4bca0f6, SET)]:
        edge(t, a, site, y)
        links.append([hex(site), t.read(site, 5).hex(), hex(y)])

    body, rows = fn[1], relocs(fn)
    target = t.read(SET, len(body))
    if not (len(rows) == 73 and record['non_relocation_bytes'] == 5060):
        raise AssertionError()
    helpers, wrappers, fields, got, constants = {}, {}, {}, {}, {}
    for x, k, s, d in fn[2]:
        y = destination(SET, target, x)
        fields[x] = hex(y)
        if not (k in (2, 4, 9)):
            raise AssertionError()
        if k == 2:
            constants[hex(y)] = data(t, obj, s, d, y)
            continue
        if not (d == -4):
            raise AssertionError()
        if k == 9:
            if not (t.rel[y] in t.fde):
                raise AssertionError()
            got[hex(y)] = [hex(t.rel[y]), c.demangle([s.name])[0]]
            continue
        if y == 0x63f0a50:
            if not (s.name == '_Unwind_Resume'):
                raise AssertionError()
            continue
        g = resolve(objs, obj, s)
        rec = helper(t, y, g)
        if not (helpers.setdefault(hex(y), rec) == rec):
            raise AssertionError()
        if y in WRAPPERS:
            label, tail = WRAPPERS[y]
            if not (rec['relocation_qualified'] and rec['source_size'] == 17):
                raise AssertionError()
            h = owner(objs, g)
            _, bad, labels = c.operand_check(t, h, g, y)
            if not (not bad and labels == [label]):
                raise AssertionError()
            if not (t.read(y+7, 6) == b'\xb9' + struct.pack('<I', len(label)) + b'\xe9'):
                raise AssertionError()
            if not (destination(y, t.read(y, 17), 13) == tail):
                raise AssertionError()
            [next_sym] = [sym for off, kind, sym, add in g[2] if (off, kind, add) == (13, 4, -4)]
            next_fn = resolve(objs, h, next_sym)
            wrappers[hex(y)] = dict(label=label.decode(), tail=hex(tail), code=t.read(y, 17).hex(),
                                     next=helper(t, tail, next_fn), relocations=relocs(g))
    if not (fields[1029] == '0x57d6550' and fields[1268] == '0x4e36ad0'):
        raise AssertionError()
    if not (fields[2514] == '0x51d37f0' and fields[383] == '0x5246b60'):
        raise AssertionError()
    if not ({a for a, r in helpers.items() if not r.get('relocation_qualified')} == {'0x51d37f0', '0x5246b60'}):
        raise AssertionError()
    if not (helpers['0x51d37f0']['source_size'] == 389):
        raise AssertionError()
    if not (helpers['0x51d37f0']['target_size'] == 631):
        raise AssertionError()
    if not (len(helpers['0x5246b60']['non_relocation_difference_offsets']) == 14):
        raise AssertionError()
    # Masked displacements and the corresponding edges are separate checks.
    for x in (1029, 1268, 2514):
        edge(t, SET, SET+x-1, int(fields[x], 16))
        missing = [r for r in rows if r['offset'] != x]
        if not (not c.byte_progress.compare(body, target, missing)['relocation_qualified']):
            raise AssertionError()
        changed = bytearray(target)
        changed[x] ^= 1
        if not (c.byte_progress.compare(body, changed, rows)['relocation_qualified']):
            raise AssertionError()
        if not (destination(SET, changed, x) != int(fields[x], 16)):
            raise AssertionError()
    for i in (0, 1028, 1267, 2513):
        changed = bytearray(body)
        changed[i] ^= 1
        if not (not c.byte_progress.compare(changed, target, rows)['relocation_qualified']):
            raise AssertionError()
    if not (SET+1 not in t.fde and SET+len(body) == 0x49b8388):
        raise AssertionError()
    _, other = find(objects(root/'owned'), 'SeqVisitor')
    if not (len(other[1]) == 5364):
        raise AssertionError()
    if not (other[1][1256:1261] == bytes.fromhex('b904000000')):
        raise AssertionError()
    if not (other[1][1272:1275] == bytes.fromhex('488d15') and other[1][1279] == 0xe8):
        raise AssertionError()
    w = dict(start=SET, end=t.fde[SET], offset=0, dependency='vendored-crates', component='l1-shared',
             symbol='rmp-serde any_inner for ordered pending (Address, Time) removals',
             body_sha256=sha(body), target_body_sha256=sha(target), relocations=rows,
             raw_equal_bytes=record['raw_equal_bytes'])
    ins, raw, ins_record = insertion(t, frames, root)
    return dict(target_sha256=c.SHA, insertion=ins_record, reader=record, pair=pair, path=links, helpers=helpers,
                got=got, constants=constants, wrappers=wrappers, fields=fields,
                control=dict(length=len(other[1]), sha256=sha(other[1]), bytes=other[1][1256:1284].hex()),
                uncredited_reader=w, windows=[ins], windows_total=1, bytes_total=len(raw),
                raw_equal_bytes=ins['raw_equal_bytes']), body+raw


def main():
    t = c.Target()
    imports(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    a, b = map(Path, sys.argv[1:3])
    if not (a.resolve() != b.resolve()):
        raise AssertionError()
    doc, body = build(t, frames, a)
    if not ((doc, body) == build(t, frames, b)):
        raise AssertionError()
    doc['ordering'] = ordering(t)
    print('node115', c.SHA)
    for key, addr in [('reader',SET), ('pair',PAIR)]:
        r = doc[key]
        print(hex(addr), r['bytes'], 'raw', r['raw_equal_bytes'], 'outside fields',
              r['non_relocation_bytes'], 'LSDA', len(r['frame']['lsda_hex'])//2, r['operands'])
    for addr, r in [('0x51d37f0', doc['insertion']), ('0x4c8d9d0', doc['insertion']['recursive'])]:
        print(addr, 'raw', r['raw_equal_bytes'], 'outside fields', r['non_relocation_bytes'],
              'extra CFI nops', r['frame']['extra_source_nops'])
    print('path', doc['path'])
    print('internal direct helpers', len(doc['helpers'])-2, '/', len(doc['helpers']))
    for addr, w in doc['wrappers'].items():
        nxt = w['next']
        print(addr, w['label'], w['code'], w['tail'], nxt['source_size'], nxt['target_size'], nxt.get('relocation_qualified'))
    print('control', doc['control'])
    for name, blob in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        path = HERE/name
        if '--write' in sys.argv:
            path.write_bytes(blob)
        if not (path.read_bytes() == blob):
            raise AssertionError()
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
