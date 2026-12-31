"""RE-005 #3912. Follow the pretty JSON vote r arm into the hash and boolean map writer."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile


if not __debug__:
    raise SystemExit('assertions required')
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
REL = 'research/work-items/RE-005-vote-r-511ebd0'
WINDOW_PREFIX = 'node115-aw-vote-r-'
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
R = C["R"]
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE, SITE, SEQ = 0x511ebd0, 1087, 0x53c05b2, 0x502db90
SIZES = {START: SIZE}
LABELS = {START: 'serde TaggedSerializer::serialize_newtype_variant pretty JSON VoteGlobalAction r'}
SITES = {SITE: (START, SIZE, 'r', SEQ)}
REFS = {119: 0x510d230, 225: 0x50a3510, 274: 0x510d230, 552: SEQ, 658: 0x64df508,
        796: 0x91c251, 803: 0x64a1eb8, 814: 0x64df730, 1064: 0x64a1e70,
        1070: 0x64df520, 1077: 0x64a1e40, 1083: 0x64df848,
        **dict.fromkeys((734, 841, 877, 910, 943, 976, 1012, 1048), 0x5963a10)}


def collector(im, funcs, actual):
    path = PACKETS/'RE-002-i3929-json-collect-seq-p10'
    doc = json.loads((path/'comparison.json').read_bytes())
    assert doc['target_sha256'] == R.SHA
    r, = [r for r in doc['records'] if r['start'] == SEQ]
    assert 'H256, bool' in r['symbol'] and r['end'] == SEQ+2030
    code = (path/'bodies.bin').read_bytes()[r['source_offset']:][:2030]
    target = im.body(SEQ)
    assert digest(code) == r['source_body_sha256'] and digest(target) == r['target_body_sha256']
    result = compare(code, target, r['relocations'])
    assert result['relocation_qualified'] and len(r['relocations']) == 25
    calls = {g['offset']: im.operand(SEQ, g['offset']) for g in r['relocations']}
    assert calls == {o['offset']: int(o['address'], 16) for o in r['operands']}
    assert calls[342] == 0x513a2f0 and calls[836] == 0x4e1c140
    assert im.at(0x502deb7, 10) == bytes.fromhex('be42000000b920000000')
    assert im.at(0x502ded8, 5) == im.at(0x511edfc, 5) == bytes.fromhex('4885c00f85')

    obj, local, fields = funcs[actual]
    assert len(local) == len(target) and not C['qualified'](funcs[actual], target)
    excluded = {g['offset']+i for g, _ in fields for i in range(g['width'])}
    bad = [i for i in range(2030) if i not in excluded and local[i] != target[i]]
    assert len(bad) == 61 and target[341] == 0xe8 and local[341:343] == bytes.fromhex('ff15')
    refs = {g['offset']: v for g, (k, v) in fields if k == 'symbol'}
    assert 'Tree' in refs[343] and 'next' in refs[343]
    writer = funcs[refs[836]]
    assert 'serialize_raw' in refs[836] and obj != writer[0]
    assert C['qualified'](writer, im.body(calls[836]))
    return dict(same_build_size=len(local), same_build_sha256=digest(local),
                fixed_mismatches=bad, writer_sha256=digest(writer[1]), witness=path.name,
                source_sha256=digest(code), target_sha256=digest(target),
                comparison=result, destinations=calls)


rust_location = runpy.run_path(str(PACKETS/'RE-005-vote-x-511f170/census.py'))['rust_location']


def operands(im, funcs, relative, name, start):
    obj, body, fields = funcs[name]
    rows = []
    for f, (kind, arg) in fields:
        off = f['offset']
        assert (f['width'], f['addend'], body[off:off+4]) == (4, -4, bytes(4))
        dest = im.operand(start, off)
        row = dict(offset=off, destination=dest)
        if kind == 'bytes':
            assert f['kind'] == 2 and bytes.fromhex(arg) == b'internal error: entered unreachable code'
            assert im.at(dest, 40).hex() == arg
            row['literal'] = arg
        elif kind == 'data':
            _, n, line, column = struct.unpack('<QQII', im.at(dest, 24))
            assert f['kind'] == 2 and rust_location(obj, name, off) == (line, column)
            assert im.at(relative[dest], n).endswith(b'/serde_json/src/ser.rs')
            row.update(path_va=relative[dest], line=line, column=column)
        else:
            assert kind == 'symbol'
            if f['kind'] == 9:
                suffix, = [k for k, v in C['SLOTS'].items() if v == dest]
                assert arg.endswith(suffix)
                row['symbol'] = suffix
                if arg == 'memcpy':
                    rows.append(row)
                    continue
                dest = relative[dest]
                row['pointee'] = dest
            else:
                assert f['kind'] == 4 and body[off-1] == 0xe8
                tags = {0x510d230: 'serialize_key', 0x50a3510: 'format_escaped_str_contents',
                        0x5963a10: 'do_reserve_and_handle', SEQ: 'collect_seq'}
                assert tags[dest] in arg
                row['symbol'] = tags[dest]
            if dest == SEQ:
                assert start == START and off == 552
                assert obj == funcs[arg][0]
                row['sequence'] = collector(im, funcs, arg)
            else:
                assert C['qualified'](funcs[arg], im.body(dest)), (hex(dest), arg)
                row.update(object_sha256=digest(funcs[arg][1]), size=len(im.body(dest)),
                           target_sha256=digest(im.body(dest)))
        rows.append(row)
    return rows


def examine(im, fdes, relative, root, control=False):
    exe, linked, funcs = C['load'](root/'build')
    pairs = [(name, mapping[SITE]) for name, mapping in C['edges'](
        im, funcs, C['PARENT'], 'VoteGlobalAction', SITES)]
    lengths = sorted(len(funcs[s][1]) for _, s in pairs)
    print('r at', hex(SITE), 'matching parents', len(pairs), 'wrapper sizes', lengths)
    assert len(pairs) == 2
    target = im.body(START)
    if control:
        assert lengths == [772, 1067]
        assert SIZE not in lengths and all(not C['qualified'](funcs[s], target) for _, s in pairs)
        obj, code, fields = next(funcs[s] for _, s in pairs if len(funcs[s][1]) == 1067)
        seq, = [v for g, (k, v) in fields if k == 'symbol' and 'collect_seq' in v and g['offset'] == 545]
        writer, = [v for _, (k, v) in funcs[seq][2] if k == 'symbol' and 'serialize_raw' in v]
        assert obj == funcs[seq][0] == funcs[writer][0]
        assert code[549:553] == bytes.fromhex('c6432001')
        return
    assert lengths == [772, SIZE]
    caller, name = next((c, s) for c, s in pairs if C['qualified'](funcs[s], target))
    candidates = [s for s, fn in funcs.items() if C['qualified'](fn, target)]
    assert candidates == [name]
    assert im.at(SITE-5, 5) == bytes.fromhex('b910000000')
    _, body, fields = funcs[name]
    ops = operands(im, funcs, relative, name, START)
    assert {o['offset']: o['destination'] for o in ops} == REFS
    addr, size = linked[name]
    assert size == SIZE
    frame = C['link'].frame(exe, C['frames'](exe)[addr], size)
    assert frame == C['link'].frame(im.data, fdes[START], size)
    masks = [r for r, w in fields]
    raw = compare(body, target, masks)
    fixed = set(range(size)) - {f['offset']+i for f in masks for i in range(4)}
    def valid_body(data):
        return (len(data) == size and all(body[i] == data[i] for i in fixed) and
                all(START+off+4+struct.unpack_from('<i', data, off)[0] == d for off, d in REFS.items()))
    assert len(fixed) == 1007 and valid_body(target)
    assert not valid_body(target[:-1]) and not valid_body(target+b'\0')
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not valid_body(bad)
    print(hex(START), hex(START+SIZE), 'raw', raw['raw_equal_bytes'], 'fixed', len(fixed),
          'fields', len(masks), 'CFI equal, no LSDA')
    print('collector', hex(SEQ), '2030 bytes, separate witness qualifies, local 61 fixed differences, writer 0x4e1c140 qualifies')
    row = dict(start=START, end=START+SIZE, key=LABELS[START], caller_site=SITE,
               symbol=R.short(name), source_offset=0, source_body_sha256=digest(body),
               target_sha256=digest(target), frame=frame, comparison=raw,
               relocations=masks, operands=ops)
    return row, body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('roots', type=Path, nargs=3)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    assert len({root.resolve() for root in args.roots}) == 3
    im = R.Image(R.NODE.read_bytes())
    assert digest(im.data) == R.SHA
    frames, relative = C['frames'](im.data), C['dynamics'](im)
    row, body = examine(im, frames, relative, args.roots[0])
    assert (row, body) == examine(im, frames, relative, args.roots[1])
    examine(im, frames, relative, args.roots[2], control=True)
    doc = dict(target_sha256=R.SHA, records=[row])
    print(R.SHA, 'both builds equal, lib control rejected, both bounds and all flips rejected')
    for name, content in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', body)]:
        if args.write:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
    if args.register:
        register()


def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, start) in enumerate(zip(records, SIZES, strict=True)):
        size, key = SIZES[start], LABELS[start]
        require(row['start'] == start and row['end'] == start+size and row['key'] == key, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=key,
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI and no LSDA',
            source_kind='Rust serde TaggedSerializer generic from RE-010 harness',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
