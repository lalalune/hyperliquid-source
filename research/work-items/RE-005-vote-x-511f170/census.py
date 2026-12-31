"""RE-005 #3912. Follow the pretty JSON vote x arm into the u64 sequence writer."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit('assertions required')
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
PACKETS = Path('research/work-items')
REL = 'research/work-items/RE-005-vote-x-511f170'
WINDOW_PREFIX = 'node115-aw-vote-x-'
C = runpy.run_path(str(PACKETS/'RE-005-i3912-pretty-vote-variants/census.py'))
R = C["R"]
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

START, SIZE, SITE, SEQ = 0x511f170, 872, 0x53c14db, 0x505e3d0
SIZES = {START: SIZE}
LABELS = {START: 'serde TaggedSerializer::serialize_newtype_variant pretty JSON VoteGlobalAction x'}
SITES = {SITE: (START, SIZE, 'x', SEQ)}
REFS = {116: 0x510d230, 221: 0x50a3510, 268: 0x510d230, 337: SEQ, 444: 0x64df508,
        572: 0x91c251, 579: 0x64a1eb8, 590: 0x64df730, 849: 0x64a1e70,
        855: 0x64df520, 862: 0x64a1e40, 868: 0x64df848,
        **dict.fromkeys((510, 617, 653, 686, 719, 758, 797, 833), 0x5963a10)}


# Adapted from RE-005-i3912-pretty-vote-variants for the copied JSON tree.
def rust_location(obj, name, offset):
    with obj.open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.symtab')
        function, = table.get_symbol_by_name(name)
        require(function['st_value'] == 0, 'function offset')
        section = elf.get_section_by_name('.rela' + elf.get_section(function['st_shndx']).name)
        rel, = [r for r in section.iter_relocations() if r['r_offset'] == offset]
        sym = table.get_symbol(rel['r_info_sym'])
        data = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and data.data_size == 24, 'Location')
        file_ref, = elf.get_section_by_name('.rela' + data.name).iter_relocations()
        file_sym = table.get_symbol(file_ref['r_info_sym'])
        _, size, line, col = struct.unpack('<QQII', data.data())
        path = elf.get_section(file_sym['st_shndx']).data()[file_sym['st_value']:]
        require(file_ref['r_offset'] == 0 and file_ref['r_info_type'] == 1 and
                file_ref['r_addend'] == 0 and len(path) >= size + 1 and path[size] == 0 and
                path[:size].endswith(b'/json/src/ser.rs'), 'source path')
        return line, col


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
                        0x5963a10: 'do_reserve_and_handle', SEQ: 'collect_seq',
                        0x4dfe400: 'u64$GT$5write'}
                assert tags[dest] in arg
                row['symbol'] = tags[dest]
            assert C['qualified'](funcs[arg], im.body(dest)), (hex(dest), arg)
            row.update(object_sha256=digest(funcs[arg][1]), size=len(im.body(dest)),
                       target_sha256=digest(im.body(dest)))
            if dest == SEQ:
                assert start == START and off == 337
                child = operands(im, funcs, relative, arg, dest)
                assert len(child) == 12 and child[3]['destination'] == 0x4dfe400
                row['sequence_calls'] = child
        rows.append(row)
    return rows


def examine(im, fdes, relative, root, control=False):
    exe, linked, funcs = C['load'](root/'build')
    pairs = [(name, mapping[SITE]) for name, mapping in C['edges'](
        im, funcs, C['PARENT'], 'VoteGlobalAction', SITES)]
    lengths = sorted(len(funcs[s][1]) for _, s in pairs)
    print('x at', hex(SITE), 'matching parents', len(pairs), 'wrapper sizes', lengths)
    assert len(pairs) == 2
    target = im.body(START)
    if control:
        assert SIZE not in lengths and all(not C['qualified'](funcs[s], target) for _, s in pairs)
        return
    assert lengths == [572, SIZE]
    caller, name = next((c, s) for c, s in pairs if C['qualified'](funcs[s], target))
    candidates = [s for s, fn in funcs.items() if C['qualified'](fn, target)]
    valid = []
    for s in candidates:
        matches = [v for f, (k, v) in funcs[s][2] if f['offset'] == 337 and k == 'symbol']
        if any(v in funcs and C['qualified'](funcs[v], im.body(SEQ)) for v in matches):
            valid.append(s)
    assert valid == [name] and len(candidates) == 6
    hip = {v for parent, (_, _, refs) in funcs.items() if 'Hip3DeployAction$GT$9serialize' in parent
           for r, (k, v) in refs if k == 'symbol' and v in candidates}
    assert hip == set(candidates) - {name}
    assert im.at(SITE-5, 5) == b'\xb9\x16\0\0\0'
    print('qualified wrappers', len(candidates), 'matching +337 callee', len(valid))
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
    assert len(fixed) == 792 and valid_body(target)
    assert not valid_body(target[:-1]) and not valid_body(target+b'\0')
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        assert not valid_body(bad)
    print(hex(START), hex(START+SIZE), 'raw', raw['raw_equal_bytes'], 'fixed', len(fixed),
          'fields', len(masks), 'CFI equal, no LSDA')
    print('collector', hex(SEQ), '848 bytes, u64 write 0x4dfe400, 322 bytes, both qualified')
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
    print(R.SHA, 'both builds equal, bare collections rejected, both bounds and all flips rejected')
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
