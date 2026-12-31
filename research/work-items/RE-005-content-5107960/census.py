"""RE-005 #3912. Recursive pretty JSON Content writer."""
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
REL = 'research/work-items/RE-005-content-5107960'
WINDOW_PREFIX = 'node115-aw-content-5107960'
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
R = C["R"]
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE = 0x5107960, 8657
SIZES = {START: SIZE}
LABELS = {START: 'serde::private::ser::content::Content::serialize pretty serde_json for Action'}
PARENTS = {0x50aa680: 'SerializeTupleVariantAsMapValue', 0x50b3130: 'SerializeStructVariantAsMapValue'}
TABLES = {0x91ad1c: -4, 0x91ad8c: 108, 0x91adfc: 220}
rust_location = runpy.run_path(str(PACKETS/'RE-005-vote-x-511f170/census.py'))['rust_location']
SLOTS = {0x64df730: ('panicking5panic', 0x1680e60), 0x64df520: ('panic_const_add_overflow', 0x1681da0),
         0x64df848: ('panic_const_sub_overflow', 0x1681e40),
         0x64df508: ('memcpy', None), 0x64e5fb0: ('f32', 0x5d0e0a0),
         0x64e13d0: ('f64', 0x5d0e4c0), 0x64e0b08: ('Error6syntax', 0x5c54800)}


def parents(im, funcs, name):
    for addr, pattern in PARENTS.items():
        assert im.at(addr+112, 1) == bytes([0xe8]) and im.operand(addr, 113) == START
        found = [n for n, fn in funcs.items() if pattern in n and C['qualified'](fn, im.body(addr))
                 and any(g['offset'] == 113 and v == name for g, (_, v) in fn[2])]
        assert len(found) == 1 and len(im.body(addr)) == 568


def operands(im, funcs, relative, name):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    target = im.body(START)
    insns = {i.address: i.size for i in cs.disasm(target, 0)}
    assert sum(insns.values()) == SIZE
    obj, body, fields = funcs[name]
    rows, tables = [], {}
    linked = (PACKETS/'RE-002-node115-zmij-source-link/linked-code.bin').read_bytes()
    for g, (kind, arg) in fields:
        off = g['offset']
        dest = im.operand(START, off)
        assert g['width'] == 4 and body[off:off+4] == bytes(4)
        assert g['addend'] == (TABLES[dest] if kind == 'table' else -4)
        row = dict(offset=off, destination=dest, kind=kind)
        if kind == 'table':
            assert g['kind'] == 2
            # read_object includes adjacent tables in the same rodata section.
            entries = arg[:28]
            assert len(entries) == 28 and all(i in insns for i in entries)
            assert R.refers(im, START, off, ('table', entries))
            assert tables.setdefault(dest, entries) == entries
        elif kind == 'data':
            assert g['kind'] == 2
            _, size, line, col = struct.unpack('<QQII', im.at(dest, 24))
            assert im.at(relative[dest], size).endswith(b'/serde_json/src/ser.rs')
            # The tuple helper adds 12 lines and the formatter hint adds one more.
            local, column = rust_location(obj, name, off)
            assert local == line + (13 if line >= 1804 else 12) and column == col
            row.update(path_va=relative[dest], line=line, column=col, source_line=local)
        elif kind == 'bytes':
            assert g['kind'] == 2
            if off in (1887, 1895):
                # Two pcmpeqb operands cover overlapping chunks of the same 30-byte token.
                assert body[off-4:off-1] == bytes.fromhex('660f74')
                token = b'$serde_json::private::RawValue'
                actual = token[-16:] if off == 1887 else token[:16]
                assert bytes.fromhex(arg)[:16] == actual
                arg = actual.hex()
            assert R.refers(im, START, off, ('bytes', arg))
            row['literal'] = arg
        else:
            assert kind == 'symbol'
            row['symbol'] = R.short(arg)
            if g['kind'] == 9:
                tag, resolved = SLOTS[dest]
                assert tag in arg
                if resolved is None:
                    assert arg == 'memcpy' and dest not in relative
                    rows.append(row)
                    continue
                assert relative[dest] == resolved
                row['pointee'] = dest = resolved
            else:
                assert g['kind'] == 4 and body[off-1] in (0xe8, 0xe9)
            code = im.body(dest)
            if dest in (0x4fcdae0, 0x5130dc0):
                # Keep the two mismatched tuple helpers distinct from independent witnesses.
                path = PACKETS/'RE-010-alt-action-serializers'
                doc = json.loads((path/'comparison.json').read_bytes())
                assert doc['target_sha256'] == R.SHA
                r, = [r for r in doc['records'] if r['start'] == dest]
                assert r['end'] == dest+len(code)
                other = (path/'bodies.bin').read_bytes()[r['source_offset']:][:len(code)]
                assert digest(other) == r['source_body_sha256']
                assert compare(other, code, r['relocations'])['relocation_qualified']
                assert not C['qualified'](funcs[arg], code)
                row.update(witness=path.name, witness_sha256=digest(other),
                           local_size=len(funcs[arg][1]), local_sha256=digest(funcs[arg][1]))
            elif dest in (0x5d0e0a0, 0x5d0e4c0):
                assert 'write_to_zmij_buffer' in arg
                begin, size = (0, 1050) if dest == 0x5d0e0a0 else (1050, 945)
                assert linked[begin:begin+size] == code
                row['witness'] = 'RE-002-node115-zmij-source-link'
            else:
                assert (dest == START) == (arg == name)
                assert C['qualified'](funcs[arg], code), (hex(dest), arg)
                row['object_sha256'] = digest(funcs[arg][1])
            row.update(size=len(code), target_sha256=digest(code))
        rows.append(row)
    assert set(tables) == set(TABLES)
    assert sum(r['destination'] == START for r in rows) == 9
    assert sum(r['kind'] == 'bytes' for r in rows) == 56
    return rows, tables


def examine(im, fdes, relative, root, control=False):
    exe, linked, funcs = C['load'](root/'build')
    target = im.body(START)
    assert len(target) == SIZE
    want = 8625 if control else SIZE
    name, = [n for n, (_, b, _) in funcs.items()
             if 'content..Content$u20$as$u20$serde_core..ser..Serialize$GT$9serialize' in n and len(b) == want]
    parents(im, funcs, name)
    _, body, fields = funcs[name]
    if control:
        assert not any(C['qualified'](fn, target) for fn in funcs.values())
        print('tuple control', len(body), 'vs', SIZE)
        return
    masks = [g for g, _ in fields]
    raw = compare(body, target, masks)
    assert raw['relocation_qualified'] and len(masks) == 194
    assert [n for n, fn in funcs.items() if C['qualified'](fn, target)] == [name]
    ops, tables = operands(im, funcs, relative, name)
    addr, size = linked[name]
    assert size == SIZE
    frame = C['link'].frame(exe, C['frames'](exe)[addr], size)
    assert frame == C['link'].frame(im.data, fdes[START], size)
    # Re-encode the checked destinations, then test both bounds and each byte.
    expected = bytearray(body)
    for op in ops:
        i = op['offset']
        struct.pack_into('<i', expected, i, op['destination']-START-i-4)
    assert expected == target and target[:-1] != expected and target+b'\0' != expected
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert bad != expected
    print(hex(START), hex(START+SIZE), raw['raw_equal_bytes'], 'raw', raw['non_relocation_bytes'],
          'fixed, 194 fields, 56 literals, 84 switch entries, 9 self calls, equal CFI')
    row = dict(start=START, end=START+SIZE, key=LABELS[START], parents=PARENTS,
               symbol=R.short(name), source_offset=0, source_body_sha256=digest(body),
               target_sha256=digest(target), frame=frame, comparison=raw,
               relocations=masks, operands=ops, tables=tables)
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
    print(R.SHA, 'both builds equal, tuple control rejected, both bounds and all flips rejected')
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
            id=WINDOW_PREFIX, component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=key,
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI and no LSDA',
            source_kind='Rust serde Content serializer from RE-010 harness',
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
