"""RE-005 #3912. Duration fields of tagged VoteGlobalAction and the Order Cloid."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-buffered-fields-50b22c0'
WINDOW_PREFIX = 'node115-aw-buffered-fields-50b22c0'
N = runpy.run_path('research/work-items/RE-005-i3912-named-outcomes/census.py')
R = N['R']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

JSON, RMP, DURATION, STRING = 0x50b22c0, 0x50b2620, 0x50bacf0, 0x4fe6680
CLOID, FIXED, HEX = 0x4fee810, 0x4fe3da0, 0x64e4d08
DROP, RESUME = 0x50f0be0, 0x63f0a50
ALLOC, ERROR, RAW, COPY, PANIC, GROW = 0x64df480, 0x64df490, 0x64df498, 0x64df508, 0x64df4c0, 0x64e5f98
SLOTS = {HEX: ('to_hex_raw', 0x2eabb50), ALLOC: ('_rjem_malloc', 0x6355830), ERROR: ('handle_alloc_error', 0x141e251),
         RAW: ('handle_error', 0x141e264), COPY: ('memcpy', 'memcpy'),
         PANIC: ('panic_in_cleanup', 0x1680cab), GROW: ('grow_one', 0x43bc0c0)}
DIRECT = {FIXED: 'serialize_newtype_struct', DURATION: 'Unvalidated', STRING: 'serialize_newtype_struct', DROP: 'content..Content',
          RESUME: '_Unwind_Resume'}
NAMES = {0x924f20: 'Cloid', 0x928ee8: 'DecimalString', 0x929d90: 'DurationString', 0x91b781: 'Unvalidated'}
FIELD = [DURATION, ALLOC, GROW, ERROR, DROP, PANIC, DROP, RESUME, PANIC]
FIELDS = {JSON: FIELD, RMP: FIELD, CLOID: [0x924f20, FIXED, *FIELD[1:]],
          FIXED: [HEX, RAW, ALLOC, COPY, ALLOC, ERROR, RAW, DROP, RESUME, PANIC],
          DURATION: [0x928ee8, STRING, ALLOC, 0x929d90, ALLOC, 0x91b781, ERROR, ERROR,
                     DROP, PANIC, DROP, RESUME, PANIC],
          STRING: [RAW, ALLOC, COPY, ALLOC, ERROR, RAW, DROP, RESUME, PANIC]}
CALLS = {CLOID: {0x51789b0: (0x5178ca7,)},
         JSON: {0x53affb0: (0x53b021a, 0x53b0240, 0x53b0759),
                0x53bf840: (0x53bfaaa, 0x53bfad0, 0x53bffe9)},
         RMP: {0x53b7790: (0x53b79e9, 0x53b7a13, 0x53b7fc1),
               0x53ba900: (0x53bab59, 0x53bab83, 0x53bb131)}}


def callers(im, va):
    import capstone as c
    md = c.Cs(c.CS_ARCH_X86, c.CS_MODE_64)
    result = []
    for parent, sites in CALLS[va].items():
        ops = list(md.disasm_lite(im.body(parent), parent))
        assert ops[-1][0]+ops[-1][1] == im.ends[parent]
        ix = [i for i, (_, _, op, arg) in enumerate(ops) if (op, arg) == ('call', hex(va))]
        for i, site, key in zip(ix, sites, 'c' if va == CLOID else 'gvh', strict=True):
            assert ops[i][0] == site and im.at(site, 1) == b'\xe8' and im.operand(site, 1) == va
            prefix, length = (b'\x48\x8d\x35', 'edx, 1') if va == JSON else (b'\x48\x8d\x15', 'ecx, 1')
            addr, = [a for a, _, _, _ in ops[i-5:i] if im.at(a, 3) == prefix]
            assert ('mov', length) in [op[2:] for op in ops[i-5:i]]
            assert im.at(im.operand(addr, 3), 1) == key.encode()
            result.append(dict(parent=parent, end=im.ends[parent], call=site, key=key,
                               key_address=im.operand(addr, 3), instructions=im.at(addr, site+5-addr).hex()))
    return result


def extract(root):
    fs = {}
    for path in sorted((root/'build'/R.TRIPLE/'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, code, refs in R.read_object(path)[0]:
                fs[name] = path, code, refs
    return fs


def field(fs, size):
    role = 'content..SerializeStruct$LT$' if size == 447 else 'SerializeStructVariantAsMapValue'
    name, = [n for n, (_, b, _) in fs.items() if len(b) == size and role in n and 'serialize_field' in n]
    return name


def measure(im, rel, fs, va, name, links):
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    with path.open('rb') as stream:
        assert masks == [m for m, _ in N['operands'](ELFFile(stream), name)]
    stats = compare(code, im.body(va), masks)
    assert len(code) == len(im.body(va)) and stats['relocation_qualified']
    edges = []
    for (m, (k, v)), dest in zip(refs, FIELDS[va], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in DIRECT else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if kind == 2:
            literal = NAMES[dest]
            assert k == 'bytes' and bytes.fromhex(v) == im.at(dest, len(literal)) == literal.encode()
            edge['literal'] = literal
            continue
        assert k == 'symbol'
        edge['symbol'] = R.short(v)
        if kind == 9:
            role, resolved = SLOTS[dest]
            assert code[off-2:off] == b'\xff\x15' and role in v and rel[dest] == resolved
            edge['pointee'] = dest = resolved
        else:
            assert code[off-1] == 0xe8 and DIRECT[dest] in v
        assert links.setdefault(dest, v) == v
        if v not in fs:
            assert dest in (0x6355830, 0x2eabb50, RESUME, 'memcpy')
            continue
        _, child, fields = fs[v]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in fields])['relocation_qualified']
        edge.update(local_sha256=digest(child), local_size=len(child), target_size=len(target), qualified=ok)
        if dest in (DURATION, STRING, FIXED):
            assert ok
    return dict(start=va, end=im.ends[va], symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(va)), comparison=stats, relocations=masks, edges=edges)


def mutations(im, row, code):
    va = row['start']
    target = im.body(va)

    def accepted(b):
        return (len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified']
                and all(va+off+4+struct.unpack_from('<i', b, off)[0] == dest
                        for off, dest in zip([m['offset'] for m in row['relocations']], FIELDS[va], strict=True)))

    assert accepted(target) and not accepted(target[:-1]) and not accepted(target+b'\0')
    for i in range(len(target)):
        b = bytearray(target)
        b[i] ^= 1
        assert not accepted(b)


def unwind(im, path, name, va):
    # Multiple same-size FDEs can occur in the same object. Follow the relocation.
    import subprocess
    e = N['frame'].load('RE-005-node115-error-drop-glue', 'check.py')
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        symbols = obj.get_section_by_name('.symtab')
        fn, = symbols.get_symbol_by_name(name)
        offset, = [r['r_offset'] - 8 for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if r['r_info_type'] == 2 and r['r_addend'] == 0 and
                   symbols.get_symbol(r['r_info_sym'])['st_shndx'] == fn['st_shndx']]
    block, = [b for b in e.sh('readelf', '-wF', str(path)).split('\n\n')
              if b.strip().startswith(f'{offset:08x} ') and 'FDE' in b]
    source, = e.fde_rows(block, 0, len(im.body(va)))
    with subprocess.Popen(['readelf', '-wF', R.NODE], stdout=subprocess.PIPE, text=True) as proc:
        capture = False
        lines = []
        for line in proc.stdout:
            if f'pc={va:016x}..{im.ends[va]:016x}' in line:
                capture = True
            if capture:
                lines.append(line)
                capture = bool(line.strip())
        assert proc.wait() == 0
    target, = e.fde_rows(''.join(lines), va, im.ends[va])
    assert source == target and source
    print(len(source)-1, 'equal CFI rows')
    print(e.lsda(str(path), name, va))


def collect(im, rel, fs, check_frames):
    links = {JSON: field(fs, 391), RMP: field(fs, 437), CLOID: field(fs, 447)}
    rows, blob = [], bytearray()
    for va in FIELDS:
        name = links[va]
        path, code, _ = fs[name]
        row = measure(im, rel, fs, va, name, links)
        if va in CALLS:
            row['callers'] = callers(im, va)
        row['source_offset'] = len(blob)
        blob.extend(code)
        rows.append(row)
        if check_frames:
            c = row['comparison']
            print(hex(va), hex(im.ends[va]), len(code), 'bytes', c['raw_equal_bytes'], 'raw',
                  c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
            for site in row.get('callers', []):
                print('  caller', hex(site['parent']), hex(site['call']), site['key'], site['instructions'])
            mutations(im, row, code)
            unwind(im, path, name, va)
    return rows, bytes(blob)


def witnesses(im):
    # The locally different growth and cleanup bodies have independent registrations.
    windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for dest in (DROP, 0x43bc0c0, 0x2eabb50):
        w = windows[dest]
        src = w['source']
        target = im.body(dest)
        code = (ROOT/src['path']).read_bytes()[src['offset']:src['offset']+len(target)]
        assert w['end'] == im.ends[dest] and digest(code) == src['body_sha256']
        if w.get('relocations'):
            ref = w['relocations']
            fields = json.loads((ROOT/ref['path']).read_bytes())
            for step in ref['pointer']:
                fields = fields[step]
            assert compare(code, target, fields)['relocation_qualified']
        else:
            assert code == target
        print('independent witness', w['id'], len(code), digest(code))
    assert im.at(RESUME, 2) == b'\xff\x25' and im.operand(RESUME, 2) == 0x64ee178
    with R.NODE.open('rb') as stream:
        obj = ELFFile(stream)
        table = obj.get_section_by_name('.rela.plt')
        slot, = [r for r in table.iter_relocations() if r['r_offset'] == 0x64ee178]
        assert slot['r_info_type'] == 7
        assert obj.get_section(table['sh_link']).get_symbol(slot['r_info_sym']).name == '_Unwind_Resume'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('repeat', type=Path)
    parser.add_argument('control', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    assert len({p.resolve() for p in [args.first, args.repeat, args.control]}) == 3
    rows, data = collect(im, rel, extract(args.first), True)
    assert (rows, data) == collect(im, rel, extract(args.repeat), False)
    print('Two builds agree. All byte mutations and both length mutations rejected per function.')
    witnesses(im)
    fs = extract(args.control)
    for row in rows[:2]:
        va = row['start']
        _, b, refs = fs[field(fs, len(im.body(va)))]
        off = row['source_offset']
        assert b == data[off:off+len(b)] and [m for m, _ in refs] == row['relocations']
        _, child, _ = fs[refs[0][1][1]]
        assert len(child) == 155 and len(im.body(DURATION)) == 272
        print('No DurationString', hex(va), 'same field bytes but child', len(child), digest(child))
    _, outer, refs = fs[field(fs, 447)]
    assert outer == data[828:1275] and [m for m, _ in refs] == rows[2]['relocations']
    _, wide, fields = fs[refs[1][1][1]]
    assert len(wide) == 295 and len(im.body(FIXED)) == 297
    assert bytes.fromhex('be2a000000b914000000') in wide
    assert bytes.fromhex('be22000000b910000000') in im.body(FIXED)
    print('20-byte control, same outer, child', len(wide), digest(wide), 'buffer 42, input 20')
    doc = dict(target_sha256=R.SHA, records=rows[:3], helpers=rows[3:])
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(doc['records'])


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] == [(JSON, JSON+391), (RMP, RMP+437), (CLOID, CLOID+447)], 'scope')
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        # c80cb17e9c registered both duration copies during the integration queue.
        if va != CLOID:
            continue
        label = 'Order optional Cloid field buffering, MessagePack'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, payload call sites with key and complete STT_FUNC',
                            source_kind='serde 1.0.229 with outlined field method, independent Rust probe',
                            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                                        length=row['end']-va, body_sha256=row['source_body_sha256']),
                            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


def register(rows):
    # Run the repository registrar once, then route its output to the owning shard.
    require(HERE == ROOT/REL, 'packet path')
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in rows:
                if row["start"] != CLOID:
                    continue
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        index = scratch/'research/byte-windows.json'
        index.write_text(json.dumps(dict(windows=[], evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(index.read_bytes())
    for component, shard in [('action-wire', 'fp-action-wire')]:
        path = ROOT/'research/byte-windows'/(shard+'.json')
        doc = json.loads(path.read_bytes())
        doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
        doc['windows'].extend(w for w in result['windows'] if w['component'] == component)
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads((ROOT/'research/byte-windows.json').read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
