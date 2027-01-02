"""RE-001 #3906. Static comparison of four map visitors over 48- and 120-byte rows."""
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
for suffix in ('spot-pmr-27dc7f0', 'locus-sets-27d7d30'):
    sys.path.insert(0, str(HERE.parent / ('RE-001-node115-' + suffix)))
import sets
import locus
import levels as lv

c = lv.c
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Caller, site, visitor, scalar reader and its expected-value vtable.
SETS = {
    'locus': (locus, 0x1a93c90, 0x1a94188, 0x281aa80, 0x264a650, 0x6433fd0),
    'spot': (sets, 0x19f5700, 0x19f5bf8, 0x281df00, 0x2648520, 0x6435650),
}
FREE, PANIC, MSG = 0x64df4a0, 0x64df4c0, 0x5f7454


def pin(t, site, code):
    if not (t.read(site, len(code)//2).hex() == code):
        raise AssertionError(hex(site))
    print(hex(site), code)


def set_links(module, reader):
    lv.SLOTS[module.GROW] = 0x43bc3d0
    return [0x64df480, 0x64df498, reader, module.GROW, module.BUILD, module.NEXT,
            FREE, MSG, 0x18bdb30, 0x642e2b8, 0x64df520, module.DROP, PANIC,
            module.VECTOR, PANIC, module.DROP, FREE, lv.RESUME, PANIC]


def scalar(t, a, site, reader, vt):
    pin(t, site-27, '48894424284c894c243048c744243800000000488d7424284889fb')
    pin(t, a+0x21, '483d55550000')
    pin(t, a+0x103, '410fb63424')
    lv.edge(t, a, a+0x10b, reader)
    pin(t, a+0x110, '807c2428000f852c010000')
    pin(t, a+0x26c, '48c70001000000')
    pin(t, a+0x2a8, '488b4c0518')
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    if not (t.fde[reader] == reader+125):
        raise AssertionError()
    code = t.read(reader, 125)
    print('scalar', hex(reader), code.hex())
    if not (code[8:22].hex() == '400fb6c64889442440c644243801'):
        raise AssertionError()
    if not (lv.lea(t, reader+0x24) == vt and t.rel[vt+24] == 0x26a13d0):
        raise AssertionError()
    if not (lv.lea(t, reader+0x5c) == 0x44f07a):
        raise AssertionError()
    if not (t.read(0x44f07a, 29) == b'\x0einvalid type: \xc0\x0b, expected \xc0'):
        raise AssertionError()
    lv.edge(t, reader, reader+0x68, 0x18be120)
    if not (code[0x6d:].hex() == '48c703010000004889d84883c4505bc3'):
        raise AssertionError()
    text = lv.lea(t, 0x26a13db)
    if not (t.read(0x26a13e2, 7).hex() == 'ba11000000ffe0'):
        raise AssertionError()
    if not (t.read(text, 17) == b'a tuple of size 2'):
        raise AssertionError()
    print('expected', hex(vt), hex(t.rel[vt+24]), hex(text), t.read(text, 17))


def mempool(t):
    for site in (0x1bd6c05, 0x1bd6e5d):
        lv.edge(t, 0x1bd6460, site, 0x1b33860)
    fields = b'address_to_txslenstruct Mempool with 2 elements'
    for site in (0x1bd72f4, 0x1bd7d68):
        if not (lv.lea(t, site) == 0x5c92c5 and t.read(0x5c92c5, len(fields)) == fields):
            raise AssertionError()
        print(hex(site), hex(0x5c92c5), fields)
    pin(t, 0x1b33a30, '4889742450895c2458488d7c2428488d742450')
    pin(t, 0x281c710, '8b5e0881fb55550000')
    pin(t, 0x281c7ae, '41895e08')
    pin(t, 0x281c80e, '4839e87467')
    pin(t, 0x281c936, '4c8d773049ffcf')
    for caller, site, dest in [
            (0x1971d50, 0x1971f06, 0x1b772a0), (0x1971d50, 0x1971fb0, 0x19ad2c0),
            (0x1b33860, 0x1b33995, 0x27cb670), (0x277b0b0, 0x277b0dd, 0x2303430),
            (0x2daa670, 0x2daa70d, 0x2303430)]:
        lv.edge(t, caller, site, dest)
        print('call', hex(caller), hex(site), hex(dest))
    for drop in (0x2303430, 0x277a460):
        lv.edge(t, drop, drop+0x30, 0x23001a0)
        pin(t, drop+0x16, '488d7b10')
        pin(t, drop+0x43, '4869f060010000')
    lv.SLOTS[0x64e65e8] = 0x43bc3d0
    return [0x64df480, 0x1971d50, 0x64e65e8, 0x2daa670, 0x2303430, FREE,
            MSG, 0x18bdb30, 0x64df498, 0x277a460, PANIC, 0x2303430, FREE,
            lv.RESUME, PANIC, 0x277b0b0, lv.RESUME, PANIC]


def annotation(t, a, deps):
    for site in (0x19fd611, 0x19ff019):
        lv.edge(t, 0x19fd1b0, site, 0x1c28a60)
        print('call', hex(site), hex(0x1c28a60))
    fields = b'booksfunding_trackertwap_trackerperp_to_annotationstruct PerpDex with 4 elements'
    if not (t.read(lv.lea(t, 0x19fdf9c), len(fields)) == fields):
        raise AssertionError()
    if not (lv.lea(t, 0x19ff453) == 0x5ca0c6):
        raise AssertionError()
    print(hex(0x19fdf9c), hex(lv.lea(t, 0x19fdf9c)), fields)
    for site in (0x1c43c4c, 0x1c4410c):
        if not (lv.lea(t, site) == 0x641db30):
            raise AssertionError()
    if not (c.expecting(t, 0x641db30)[0].startswith(b'a tuple of size 2')):
        raise AssertionError()
    pin(t, a+0x19, '81fb22220000')
    pin(t, a+0x34, '4d6bfc78')
    pin(t, a+0x344, '4983c608')
    pin(t, a+0x358, '4983c678')
    pin(t, 0x230ac2c, '488b37')
    pin(t, 0x278368c, '488b7708')
    lv.SLOTS[0x64e67d8] = 0x43bcbb0
    for variant, expected in [('3-map', 1079), ('5-rows', 983)]:
        files = sorted(deps.with_name(deps.name[:-1]+variant).glob('annotation.annotation*.rcgu.o'))
        [alt] = [f for path in files for f in c.Obj(path).funcs if 'MapVisitor' in f[0]
                 and 'visit_seq' in f[0] and lv.ARRAY in c.demangle([f[0]])[0]]
        if not (len(alt[1]) == expected):
            raise AssertionError()
        print('extent control', variant, expected, lv.sha(alt[1]))
    # Five-unit, map-only control has the right extent. It drops from
    # the row base and delegates the offset to tuple glue.
    paths = sorted(deps.with_name(deps.name[:-1]+'5').glob('annotation.annotation*.rcgu.o'))
    [fn] = [f for p in paths for f in c.Obj(p).funcs
            if 'MapVisitor' in f[0] and 'visit_seq' in f[0] and len(f[1]) == 1004]
    mask = {off+i for off, *_ in fn[2] for i in range(4)}
    target = t.read(a, 1004)
    mismatch = [i for i, b in enumerate(fn[1]) if b != target[i] and i not in mask]
    if not (mismatch == list(range(0x344, 0x348))):
        raise AssertionError()
    [drop] = [sym for off, _, sym, _ in fn[2] if off == 0x354]
    if not (drop.name and 'drop_in_place::<(alt_state_decode::exch::Perp,' in c.demangle([drop.name])[0]):
        raise AssertionError()
    if not (not c.byte_progress.compare(fn[1], target, c.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    print('map only, five units', lv.sha(fn[1]), 'non-field mismatch', hex(mismatch[0]),
          fn[1][0x344:0x348].hex(), target[0x344:0x348].hex())
    return [0x64df480, 0x1c43510, 0x64e67d8, 0x2dae0d0, 0x230ac20, FREE,
            MSG, 0x18bdb30, 0x64df498, 0x2783680, 0x2775140, lv.RESUME,
            0x2775140, lv.RESUME]


def controls(t, a, body, target, rel, want, alternate):
    mask = {r['offset']+i for r in rel for i in range(4)}
    if not (len(mask) == 4*len(rel) and not any(body[i] for i in mask)):
        raise AssertionError()

    def accepts(data):
        return (len(data) == len(body)
                and all(x == data[i] or i in mask for i, x in enumerate(body))
                and all(a+r['offset']+4+struct.unpack_from('<i', data, r['offset'])[0] == dst
                        for r, dst in zip(rel, want, strict=True)))

    if not (accepts(target)):
        raise AssertionError()
    if not (not any(accepts(b) for b in (target[:-1], target+b'\0', t.read(a+1, len(body))))):
        raise AssertionError()
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    print('rejected', len(body), 'bit-0 changes, shift, truncation and extension')
    if alternate:
        other, destinations = alternate
        twin = t.read(other, len(body))
        if not (c.byte_progress.compare(body, twin, rel)['relocation_qualified']):
            raise AssertionError()
        swaps = [(r['offset'], dst, alt) for r, dst, alt in zip(rel, want, destinations, strict=True)
                 if dst != alt]
        if not (len(swaps) == 7):
            raise AssertionError()
    elif a == 0x281a080:
        swaps = [(rel[4]['offset'], want[4], 0x2783680)]
    else:
        swaps = [(rel[1]['offset'], want[1], 0x264b590)]
    for off, dst, alt in swaps:
        changed = bytearray(target)
        struct.pack_into('<i', changed, off, alt-a-off-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not accepts(changed)):
            raise AssertionError()
        print('wrong destination rejected', hex(off), hex(dst), hex(alt))


def compare(t, frames, key, deps, offset):
    alternate = None
    stride = 48
    if key == 'annotation':
        caller, site, a, size = 0x1c28a60, 0x1c28c43, 0x281a080, 1004
        stride = 120
        pair = 'alt_state_decode::exch::Perp, alt_state_decode::exch::Annotation'
        access = lv.ARRAY
        want = annotation(t, a, deps)
        links = [0x1c43510, 0x64e67d8, 0x2dae0d0, 0x230ac20, 0x2783680, 0x2775140]
        item = 'Annotation'
        required = [links[0], *links[3:]]
    elif key in SETS:
        m, caller, site, a, reader, vt = SETS[key]
        m.anchors(t)
        size = 1026
        pair = f'{sets.KEY}, alloc::collections::btree::set::BTreeSet<{m.ITEM}>'
        access = lv.BYTE
        scalar(t, a, site, reader, vt)
        want = set_links(m, reader)
        other, _, _, second, other_reader, _ = SETS['spot' if key == 'locus' else 'locus']
        alternate = second, set_links(other, other_reader)
        links = [reader, m.GROW, m.BUILD, m.NEXT, m.DROP, m.VECTOR]
        item = m.ITEM
        required = [reader, m.NEXT, m.DROP, m.VECTOR]
    else:
        if not (key == 'mempool'):
            raise AssertionError()
        caller, site, a, size = 0x1b33860, 0x1b33a43, 0x281c6f0, 798
        pair = ('alt_evm_primitives::Address, alloc::vec::Vec<(alt_evm_decode::state::Time, '
                'alt_evm_decode::node::TransactionSigned)>')
        access = lv.ARRAY
        want = mempool(t)
        links = [0x1971d50, 0x64e65e8, 0x2daa670, 0x2303430, 0x277a460, 0x277b0b0]
        item = 'TransactionSigned'
        required = [links[0], *links[3:]]
    lv.edge(t, caller, site, a)
    if not (t.fde[a] == frames[a]['end'] == a+size):
        raise AssertionError()
    print(key, 'FDE', hex(frames[a]['fde']), hex(a), hex(a+size), 'call', hex(caller), hex(site))
    paths = (sorted(deps.glob('annotation.annotation*.rcgu.o')) if key == 'annotation'
             else c.objects(deps, 'map_rows'))
    objects = [c.Obj(p) for p in paths]
    [(obj, fn)] = [(o, f) for o in objects for f in o.funcs if 'MapVisitor' in f[0]
                   and 'visit_seq' in f[0] and len(f[1]) == size]
    name, = c.demangle([fn[0]])
    if not (name.startswith(f'<small_map::de::MapVisitor<{pair}>') and access in name):
        raise AssertionError()
    if access == lv.BYTE:
        if not ('Copied<core::slice::iter::Iter<u8>>' in name):
            raise AssertionError()
    print(name)
    body, target = fn[1], t.read(a, size)
    counts, bad, literals = c.operand_check(t, obj, fn, a)
    if not (not bad and b'duplicate key' in literals):
        raise AssertionError()
    rel = lv.bindings(t, obj, fn, a, target, want)
    symbols = {}
    for r, dst in zip(rel, want, strict=True):
        print(hex(r['offset']), r['type'], hex(dst), r.get('pointee', '-'))
        if dst in links:
            if not (item in r['symbol']):
                raise AssertionError()
            if not (symbols.setdefault(dst, r['symbol']) == r['symbol']):
                raise AssertionError()
    if not (set(symbols) == set(links)):
        raise AssertionError()
    comp = c.byte_progress.compare(body, target, rel)
    if not (comp['relocation_qualified']):
        raise AssertionError()
    controls(t, a, body, target, rel, want, alternate)
    eh = lv.unwind(t, obj, fn, frames[a])
    sets.check_helpers(t, objects, symbols, item, required)
    print('raw', comp['raw_equal_bytes'], size, 'non-field', comp['equal_non_relocation_bytes'],
          'relocations', len(rel), 'LSDA', len(eh['lsda_hex'])//2)
    return body, dict(start=a, end=a+size, caller=hex(caller), call_site=hex(site),
                      component='foundation', dependency=None, rust_symbol=name,
                      symbol=f'SmallMap {stride}-byte rows ({key}, {access})::visit_seq layout model',
                      source_crate='annotation' if key == 'annotation' else 'map_rows',
                      body_sha256=lv.sha(body), target_body_sha256=lv.sha(target), offset=offset,
                      raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp, operands=dict(counts),
                      relocations=rel, unwind=eh)


def run(base, n, write):
    t = c.Target()
    if not (c.SHA == SHA):
        raise AssertionError()
    print('RE-001 #3906 node #115 Linux x86-64', SHA)
    lv.imports(t)
    frames = {f['start']: f for f in lv.fde_extents.eh_frame_records(t.raw)[1]}
    pool, rows = bytearray(), []
    for key in ('annotation', 'locus', 'mempool', 'spot'):
        deps = base / (key+n) / 'x86_64-unknown-linux-gnu/release/deps'
        if key == 'annotation':
            deps = base / ('annotation'+n+'-3')
        body, row = compare(t, frames, key, deps, len(pool))
        pool.extend(body)
        rows.append(row)
    if not (rows[1]['rust_symbol'] != rows[3]['rust_symbol']):
        raise AssertionError()
    if not (rows[1]['body_sha256'] == rows[3]['body_sha256']):
        raise AssertionError()
    if not (len({w['target_body_sha256'] for w in rows}) == 4):
        raise AssertionError()
    doc = dict(target_sha256=SHA, crate='map_rows', windows_total=len(rows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('total', len(pool), 'raw', doc['raw_equal_bytes'], 'unique bodies', doc['unique_bodies'])
    for file, data in [('bodies.bin', pool), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if write:
            (HERE / file).write_bytes(data)
        if not ((HERE / file).read_bytes() == data):
            raise AssertionError()
        print(file, lv.sha(data))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions required')
    run(Path(sys.argv[1]), sys.argv[2], '--write' in sys.argv)
