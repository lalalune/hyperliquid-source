"""RE-005 #3912. Follow the pretty JSON vote l arm into the u32 set writer."""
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
REL = 'research/work-items/RE-005-vote-l-511b3a0'
WINDOW_PREFIX = 'node115-aw-vote-l-'
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
R = C["R"]
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE, SITE, SEQ = 0x511b3a0, 868, 0x53c1315, 0x5035b50
SIZES = {START: SIZE}
LABELS = {START: 'serde TaggedSerializer::serialize_newtype_variant pretty JSON VoteGlobalAction l'}
SITES = {SITE: (START, SIZE, 'l', SEQ)}
REFS = {119: 0x510d230, 225: 0x50a3510, 274: 0x510d230, 344: SEQ, 437: 0x64df508,
        568: 0x91c251, 575: 0x64a1eb8, 586: 0x64df730, 845: 0x64a1e70,
        851: 0x64df520, 858: 0x64a1e40, 864: 0x64df848,
        **dict.fromkeys((509, 613, 649, 682, 715, 754, 793, 829), 0x5963a10)}


def collector(im, relative, funcs, actual):
    # The same-build sequence inlines next. Check a separately built witness instead.
    path = PACKETS/'RE-005-i3912-asset-sequence'
    doc = json.loads((path/'census.json').read_bytes())
    r, = doc['records']
    code = (path/'bodies.bin').read_bytes()
    target = im.body(SEQ)
    assert doc['target_sha256'] == R.SHA and r['start'] == 0x45f8db0
    assert len(target) == len(code) == 1378 and digest(code) == r['source_body_sha256']
    assert 'collect_seq' in r['symbol'] and not C['qualified'](funcs[actual], target)
    assert len(funcs[actual][1]) == 1397
    digits, = [v for _, (kind, v) in funcs[actual][2]
               if kind == 'symbol' and 'u32$GT$5write' in v]
    assert C['qualified'](funcs[digits], im.body(0x50fbec0))
    masks = r['relocations']
    result = compare(code, target, masks)
    assert result['relocation_qualified'] and len(masks) == 24
    calls = {g['offset']: im.operand(SEQ, g['offset']) for g in masks}
    expected = {215: 0x513b420, 388: 0x513b420, 1210: 0x513b420,
                601: 0x50fbec0, 1144: 0x50fbec0, 239: 0x64df508, 1103: 0x64df508,
                269: 0x64a1e88, 275: 0x64df848, 1023: 0x64a1e58, 1029: 0x64df520,
                **dict.fromkeys((334,526,667,703,830,905,941,974,1007,1263,1299,1332,1365),0x5963a10)}
    assert calls == expected
    for off in (269, 1023):
        loc = calls[off]
        _, n, line, column = struct.unpack('<QQII', im.at(loc, 24))
        assert im.at(relative[loc], n).endswith(b'/serde_json/src/ser.rs')
        assert im.at(loc+8, 16) == im.at(im.operand(r['start'], off)+8, 16)
    for a, folder, offset, size in [(0x513b420, 'wave20-mono-link', 260466, 471),
                                    (0x50fbec0, 'json-bytes-number-link', 4061, 321)]:
        linked = (PACKETS/('RE-002-node115-'+folder)/'linked-code.bin').read_bytes()
        assert linked[offset:offset+size] == im.body(a)
    return dict(same_build_size=len(funcs[actual][1]), same_build_sha256=digest(funcs[actual][1]),
                witness=path.name, source_sha256=digest(code), target_sha256=digest(target),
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
                assert start == START and off == 344
                row['sequence'] = collector(im, relative, funcs, arg)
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
    print('l at', hex(SITE), 'matching parents', len(pairs), 'wrapper sizes', lengths)
    assert len(pairs) == 2
    target = im.body(START)
    if control:
        assert lengths == [1526, 2242]
        assert SIZE not in lengths and all(not C['qualified'](funcs[s], target) for _, s in pairs)
        return
    assert lengths == [563, SIZE]
    caller, name = next((c, s) for c, s in pairs if C['qualified'](funcs[s], target))
    candidates = [s for s, fn in funcs.items() if C['qualified'](fn, target)]
    assert candidates == [name]
    assert im.at(SITE-5, 5) == bytes.fromhex('b90a000000')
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
    assert len(fixed) == 788 and valid_body(target)
    assert not valid_body(target[:-1]) and not valid_body(target+b'\0')
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not valid_body(bad)
    print(hex(START), hex(START+SIZE), 'raw', raw['raw_equal_bytes'], 'fixed', len(fixed),
          'fields', len(masks), 'CFI equal, no LSDA')
    print('collector', hex(SEQ), '1378 bytes (separate witness), same build 1397, iterator 0x513b420, digits 0x50fbec0')
    row = dict(start=START, end=START+SIZE, key=LABELS[START], caller_site=SITE,
               symbol=R.short(name), source_offset=0, source_body_sha256=digest(body),
               target_sha256=digest(target), frame=frame, comparison=raw,
               relocations=masks, operands=ops)
    return row, body


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('roots', type=Path, nargs=4)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    assert len({root.resolve() for root in args.roots}) == 4
    im = R.Image(R.NODE.read_bytes())
    assert digest(im.data) == R.SHA
    frames, relative = C['frames'](im.data), C['dynamics'](im)
    row, body = examine(im, frames, relative, args.roots[0])
    assert (row, body) == examine(im, frames, relative, args.roots[1])
    for root, wrapped in zip(args.roots[2:], (True, False), strict=True):
        src = Path('tree/action/src/vote_global.rs')
        source = (root/src).read_text(encoding="utf-8")
        assert ('L_(UnvalidatedCollection<BTreeSet<u32>>)' in source) == wrapped
        assert (source == (args.roots[0]/src).read_text(encoding="utf-8")) == wrapped
        print('wrapped path control' if wrapped else 'bare control')
        examine(im, frames, relative, root, control=True)
    doc = dict(target_sha256=R.SHA, records=[row])
    print(R.SHA, 'both builds equal, alternate path and bare collections rejected, both bounds and all flips rejected')
    for name, content in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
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
        path.write_text(json.dumps(dict(shard, evidence_sha256={})), encoding="utf-8")
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False)+'\n', encoding="utf-8")
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
