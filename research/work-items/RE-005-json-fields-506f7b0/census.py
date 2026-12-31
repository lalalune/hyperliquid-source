"""RE-005 #3912. JSON map entries for Modify.oid and EvmRawTx.data."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-json-fields-506f7b0'
WINDOW_PREFIX = 'node115-aw-json-fields-506f7b0-'
BASE = runpy.run_path('research/work-items/RE-005-buffered-fields-50b22c0/census.py')
R, N = BASE['R'], BASE['N']
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

COMPACT, PRETTY, DATA = 0x506f7b0, 0x508e2c0, 0x506e0a0
ESC, KEY, BYTES, NUM, RESERVE = 0x50a3510, 0x510d230, 0x50b46e0, 0x54282a0, 0x5963a10
RAW, FORMATTED = 0x4e1c250, 0x4e1c140
MESSAGE, KEY_LOC, VALUE_LOC = 0x91c251, 0x64a1ea0, 0x64a1eb8
COPY, PANIC = 0x64df508, 0x64df730
SLOTS = {COPY: 'memcpy', PANIC: 0x1680e60}
ROLES = {ESC: 'escape_string', KEY: 'serialize_key', BYTES: 'write_data', NUM: 'u64$GT$5write',
         RAW: 'serialize_raw', FORMATTED: 'serialize_raw', RESERVE: 'do_reserve_and_handle',
         COPY: 'memcpy', PANIC: 'panicking5panic'}
FIELDS = {
    COMPACT: [ESC, RAW, NUM, COPY, MESSAGE, KEY_LOC, PANIC] + [RESERVE]*5,
    PRETTY: [KEY, FORMATTED, NUM, COPY, MESSAGE, VALUE_LOC, PANIC] + [RESERVE]*2,
    DATA: [ESC, BYTES, MESSAGE, KEY_LOC, PANIC] + [RESERVE]*4,
}
# Complete FDE lengths, caller FDE, instruction VA, literal and label.
CASES = {
    COMPACT: (540, 0x51a5790, 0x51a580d, 'oid', 'Modify.oid compact'),
    PRETTY: (315, 0x51a5bb0, 0x51a5c33, 'oid', 'Modify.oid pretty'),
    DATA: (392, 0x4f08430, 0x4f0849e, 'data', 'EvmRawTx.data compact'),
}


def extract(root):
    fs = {}
    for path in sorted((root/R.TRIPLE/'release/deps').glob('alt_action_harness-*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for name, code, refs in R.read_object(path)[0]:
                fs[name] = path, code, refs
    return fs


def entry(fs, size):
    name, = [n for n, (_, b, _) in fs.items() if len(b) == size and 'SerializeMap15serialize_entry' in n]
    return name


def caller(im, va):
    size, parent, site, key, _ = CASES[va]
    assert im.ends[va] == va + size
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ops = list(md.disasm_lite(im.body(parent), parent))
    assert ops[-1][0]+ops[-1][1] == im.ends[parent]
    i, = [i for i, (_, _, op, arg) in enumerate(ops) if (op, arg) == ('call', hex(va))]
    assert ops[i][0] == site and im.at(site, 1) == b'\xe8' and im.operand(site, 1) == va
    addr = ops[i-4][0]
    assert im.at(addr, 3) == b'\x48\x8d\x35' and ops[i-2][2:] == ('mov', f'edx, {len(key)}')
    literal = im.operand(addr, 3)
    assert im.at(literal, len(key)) == key.encode()
    return dict(parent=parent, end=im.ends[parent], call=site, key=key, key_address=literal,
                instructions=im.at(addr, site+5-addr).hex())


def location(obj, sym, im, rel, dest):
    sec = obj.get_section(sym['st_shndx'])
    ref, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert sym['st_value'] == 0 and (ref['r_offset'], ref['r_info_type'], ref['r_addend']) == (0, 1, 0)
    path = obj.get_section_by_name('.symtab').get_symbol(ref['r_info_sym'])
    n, y, x = struct.unpack('<QII', sec.data()[8:])
    data = obj.get_section(path['st_shndx']).data()[path['st_value']:][:n]
    length, line, col = struct.unpack('<QII', im.at(dest+8, 16))
    assert data.endswith(b'/src/ser.rs') and im.at(rel[dest], length).endswith(b'/serde_json/src/ser.rs')
    assert (y, x) == (line, col) == (641 if dest == KEY_LOC else 664, 42)
    return dict(file='ser.rs', line=line, column=col)


def measure(im, rel, fs, va, name, obj):
    _, code, refs = fs[name]
    fields = N['operands'](obj, name)
    masks = [m for m, _ in refs]
    assert masks == [m for m, _ in fields]
    stats = compare(code, im.body(va), masks)
    assert stats['relocation_qualified']
    edges = []
    for (m, (k, v)), (_, sym), dest in zip(refs, fields, FIELDS[va], strict=True):
        off = m['offset']
        kind = 9 if dest in SLOTS else 4 if dest in ROLES else 2
        assert m == dict(offset=off, kind=kind, width=4, addend=-4)
        assert code[off:off+4] == bytes(4) and im.operand(va, off) == dest
        edge = dict(offset=off, destination=dest)
        edges.append(edge)
        if dest == MESSAGE:
            assert k == 'bytes' and bytes.fromhex(v) == im.at(dest, 40) == b'internal error: entered unreachable code'
            edge['literal'] = bytes.fromhex(v).decode()
            continue
        if kind == 2:
            assert k == 'data'
            edge['location'] = location(obj, sym, im, rel, dest)
            continue
        assert k == 'symbol' and ROLES[dest] in v
        edge['symbol'] = R.short(v)
        if kind == 9:
            assert code[off-2:off] == b'\xff\x15' and rel[dest] == SLOTS[dest]
            edge['pointee'] = dest = rel[dest]
            if dest == 'memcpy':
                continue
        else:
            assert code[off-1] == 0xe8
        _, child, child_refs = fs[v]
        if dest == ESC:
            assert child == b'\xe9'+bytes(4)
            (jump, (tag, callee)), = child_refs
            assert jump == dict(offset=1, width=4, addend=-4, kind=4)
            assert tag == 'symbol' and 'format_escaped_str_contents' in callee
            edge['via_tail_jump'] = R.short(callee)
            _, child, child_refs = fs[callee]
        target = im.body(dest)
        ok = len(child) == len(target) and compare(child, target, [r for r, _ in child_refs])['relocation_qualified']
        edge.update(local_sha256=digest(child), local_size=len(child), target_size=len(target), qualified=ok)
        if dest == BYTES:
            assert (len(child), len(target)) == (227, 235)
        else:
            assert ok
    return dict(start=va, end=im.ends[va], symbol=R.short(name), source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(va)), comparison=stats, relocations=masks, edges=edges,
                caller=caller(im, va))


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


def checked_body(im, w, target):
    src = w['source']
    data = (ROOT/src['path']).read_bytes()
    if src['encoding'] == 'hex':
        data = bytes.fromhex(data.decode())
    start = src.get('offset', 0)
    code = data[start:start+len(target)]
    assert w['end'] == im.ends[w['start']] and len(target) == w['end'] - w['start'] and digest(code) == src['body_sha256']
    if w.get('relocations'):
        ref = w['relocations']
        fields = json.loads((ROOT/ref['path']).read_bytes())
        for step in ref['pointer']:
            fields = fields[step]
        assert compare(code, target, fields)['relocation_qualified']
    else:
        assert code == target
    return code


def witness_body(im, windows, dest, originals):
    target = im.body(dest)
    code = checked_body(im, windows[dest], target)
    if dest in originals:
        # Compare the compiler output before any operand placement as well.
        original = windows[originals[dest]]
        assert original['target'] == 'node115'
        checked_body(im, original, im.body(original['start']))
        code = checked_body(im, original, target)
    return code


def witnesses(im):

    windows = {w['start']: w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    for dest in (DATA, BYTES, ESC, RAW, FORMATTED, KEY, NUM, RESERVE, SLOTS[PANIC], *(c[1] for c in CASES.values())):
        w = windows[dest]
        code = witness_body(im, windows, dest, {DATA: 0x507a4c0, BYTES: 0x25ce7e0})
        print('independent witness', w['id'], len(code), digest(code))


def collect(im, rel, compact, pretty, frames):
    drivers = [extract(compact), extract(pretty)]
    rows, blob = [], bytearray()
    for va, (size, _, _, _, label) in CASES.items():
        fs = drivers[va == PRETTY]
        name = entry(fs, size)
        path, code, _ = fs[name]
        with path.open('rb') as stream:
            row = measure(im, rel, fs, va, name, ELFFile(stream))
        row['source_offset'] = len(blob)
        blob.extend(code)
        rows.append(row)
        if frames:
            c = row['comparison']
            print(hex(va), hex(im.ends[va]), label, size, 'bytes', c['raw_equal_bytes'], 'raw',
                  c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
            site = row['caller']
            print('  caller', hex(site['parent']), hex(site['call']), site['key'],
                  hex(site['key_address']), site['instructions'])
            mutations(im, row, code)
            BASE['unwind'](im, path, name, va)
        other = drivers[va != PRETTY]
        wrong = {COMPACT: 295, PRETTY: 782, DATA: 135}[va]
        _, alt, fields = other[entry(other, wrong)]
        roles = [R.short(v) for _, (k, v) in fields if k == 'symbol']
        assert any(('escape_string' if va == PRETTY else 'serialize_key') in r for r in roles)
        assert any(('write_data' if va == DATA else 'serialize_raw') in r for r in roles)
        assert not any(len(b) == size and 'serialize_entry' in n for n, (_, b, _) in other.items())
        if frames:
            print('  reversed key inlining', len(alt), digest(alt))
    return rows, bytes(blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=5, help='two compact, two pretty, wide')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__, 'assertions required')
    assert len({p.resolve() for p in args.builds}) == 5
    ca, cb, pa, pb, wide = args.builds
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    rows, data = collect(im, rel, ca, pa, True)
    assert (rows, data) == collect(im, rel, cb, pb, False)
    print('Two builds agree. All per-byte flips and both length mutations rejected per function.')
    fs = extract(wide)
    _, alt, fields = fs[entry(fs, 538)]
    assert 'serialize_raw' in fields[1][1][1]
    assert bytes.fromhex('be2a000000b914000000') in alt
    assert bytes.fromhex('be22000000b910000000') in im.body(COMPACT)
    assert fs[entry(fs, 392)][1] == data[-392:]
    print('20-byte ID control', len(alt), digest(alt), 'buffer 42, input 20, data unchanged')
    witnesses(im)
    doc = dict(target_sha256=R.SHA, records=rows)
    for filename, content in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, digest(content))
    if args.register:
        register(rows)


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    require([(r['start'], r['end']) for r in records] == [(va, va+c[0]) for va, c in CASES.items()], 'scope')
    windows = []
    for i, row in enumerate(records):
        va = row['start']
        if va == DATA:  # Already registered by 2eb80429e5.
            continue
        label = CASES[va][-1]+' JSON SerializeMap::serialize_entry'
        windows.append(dict(id=WINDOW_PREFIX+f'-{va:x}', target='node115', component='action-wire',
                            dependency='vendored-crates', label=label, start=va, end=row['end'],
                            target_body_sha256=row['target_body_sha256'],
                            boundary_basis='Whole FDE, payload call sites with key and complete STT_FUNC',
                            source_kind='serde 1.0.229, serde_json 1.0.154 with borrowed vector writer, independent Rust probe',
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
                if row["start"] == DATA:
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
