"""RE-005 #3912. Trace the compact jj, u and setFundingMultipliers map entries."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
REL = 'research/work-items/RE-005-json-entry-508c300'
spec = importlib.util.spec_from_file_location(
    'pretty_votes', ROOT/'research/work-items/RE-005-i3912-pretty-vote-variants/census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
from byte_progress import compare, digest, load_registry, require
from byte_windows_io import replace_windows
import register_census_delta

R = C.R
WINDOW_PREFIX = 'node115-aw-json-entry-'
TABLE = 0x91b2fc
OFFSETS = {0x508c300: [204, 245], 0x509b450: [116, 158]}
SIZES = {0x508c300: 561, 0x509b450: 344, 0x500c2d0: 1716}
LABELS = {0x508c300: 'serde SerializeMap::serialize_entry (compact JSON u8)',
          0x509b450: 'serde SerializeMap::serialize_entry (pretty JSON u8)',
          0x500c2d0: 'serde Serializer::collect_seq (compact JSON text pairs)'}


def edge(im, site, dest):
    require(im.at(site, 1) == b'\xe8' and im.operand(site, 1) == dest, 'target call')


def choose(im, funcs, site, dest, tag, sizes, parent=0x53affb0, kind='VoteGlobalAction'):
    sites = {site: (dest, 293, tag, None)}
    choices = sorted((len(funcs[m[site]][1]), m[site])
                     for _, m in C.edges(im, funcs, parent, kind, sites))
    require([v for v, _ in choices] == sizes, 'caller siblings')
    return [funcs[n] for _, n in choices]


def callee(fn, offset, label):
    name, = [s for f, (kind, s) in fn[2] if f['offset'] == offset and kind == 'symbol'
             and f['kind'] == 4 and label in s and fn[1][offset-1] == 0xe8]
    return name


def entries(im, funcs):
    writers = choose(im, funcs, 0x53b0fdf, 0x51239f0, 'jj', [274, 569])
    edge(im, 0x5123a66, 0x508c300)
    edge(im, 0x535fd94, 0x509b450)
    for writer, start, off, call in zip(writers, OFFSETS, [0x6e, 0x95],
                                        [0x5123a66, 0x535fd94], strict=True):
        name = callee(writer, off, 'serialize_entry')
        require(not C.qualified(writer, im.body(0x51239f0)), 'jj sibling')
        yield start, name, dict(target_call=call, source_caller_size=len(writer[1]),
                                source_entry_offset=off)
    shorter, _ = choose(im, funcs, 0x53b1db1, 0x512fb60, 'u', [274, 569])
    almost = funcs[callee(shorter, 0x6e, 'serialize_entry')]
    require(C.qualified(almost, im.body(0x50871b0)), 'misleading entry')
    wrong = funcs[callee(almost, 0x171, 'collect_seq')]
    require(len(wrong[1]) == 2968 and not C.qualified(wrong, im.body(0x500c2d0)), 'u control')
    print('Control entry matches 0x50871b0 but calls a 2968-byte collector, rejected')
    print('jj builds 274 and 569 vs compact 293. Pretty jj inlines decimal formatting.')


def collector(im, funcs):
    writer, _ = choose(im, funcs, 0x53b1db1, 0x512fb60, 'u', [293, 1071])
    require(C.qualified(writer, im.body(0x512fb60)), 'compact u')
    edge(im, 0x512fbc5, 0x509a2b0)
    edge(im, 0x512fbd6, 0x50871b0)
    edge(im, 0x5087320, 0x500c2d0)
    for site, label_pc, key in [(0x53d1672, 0x53d165e, b'oraclePxs'),
                                (0x53d169c, 0x53d168b, b'externalPerpPxs'),
                                (0x538227c, 0x538226b, b'externalPerpPxs')]:
        edge(im, site, 0x50871b0)
        require(im.at(im.operand(label_pc, 3), len(key)) == key, 'oracle key')
    tag = funcs[callee(writer, 0x66, 'serialize_entry')]
    require(not C.qualified(tag, im.body(0x509a2b0)), 'separate tag control')
    proof = C.entry_witness(im, 0x509a2b0)
    entry = funcs[callee(writer, 0x77, 'serialize_entry')]
    require(C.qualified(entry, im.body(0x50871b0)), 'map entry')
    operands(im, C.dynamics(im), funcs, callee(writer, 0x77, 'serialize_entry'), 0x50871b0, {})
    name = callee(entry, 0x171, 'collect_seq')
    hip, _ = choose(im, funcs, 0x519d2a7, 0x512fb60, 'setFundingMultipliers',
                    [766, 1071], 0x519c740, 'Hip3DeployAction')
    hip_name = callee(hip, 0x1da, 'collect_seq')
    require(hip_name != name and funcs[hip_name][1] == funcs[name][1], 'Hip3 object')
    operands(im, C.dynamics(im), funcs, hip_name, 0x500c2d0, {})
    print('Hip3 writer differs at 766 vs 293, both collector objects match 0x500c2d0')
    print('u 0x53b1db1 -> 0x512fb60 -> 0x50871b0 -> 0x500c2d0, separate tag witness', proof)
    yield 0x500c2d0, name, dict(target_call=0x5087320, writer_sha256=digest(writer[1]),
                               entry_sha256=digest(entry[1]), separate_tag=proof)


def digit_pairs(im, exe, address, start, refs):
    require([f['offset'] for f, w in refs] == OFFSETS[start], 'pair offsets')
    names = {w[1] for f, w in refs}
    symbol, = names
    elf = ELFFile(io.BytesIO(exe))
    obj, = elf.get_section_by_name('.symtab').get_symbol_by_name(symbol)
    require(obj['st_size'] == 200, 'pair symbol extent')
    pairs = b''.join(f'{n:02}'.encode() for n in range(100))
    offset, = elf.address_offsets(obj['st_value'], 200)
    require(exe[offset:offset+200] == im.at(TABLE, 200) == pairs, 'pair table')
    linked, = elf.address_offsets(address, SIZES[start])
    for f, w in refs:
        off = f['offset']
        require(f['kind'] == 2 and f['width'] == 4 and f['addend'] == -4 and w[0] == 'symbol'
                and im.operand(start, off) == TABLE, 'table field')
        require(address + off + 4 + struct.unpack_from('<i', exe, linked+off)[0] == obj['st_value'],
                'linked table')
    for n in range(256):
        if n < 10:
            digits = bytes([48 | n])
        elif n < 100:
            digits = pairs[2*n:2*n+2]
        else:
            h = (n * 41) >> 12
            r = n - h*100
            digits = bytes([48 | h]) + pairs[2*r:2*r+2]
        require(digits == str(n).encode(), 'decimal model')
    print('Two loads of', hex(TABLE), '00 through 99', digest(pairs), '256 decimal cases')
    return [dict(offset=f['offset'], destination=TABLE, table_sha256=digest(pairs)) for f, w in refs]


def operands(im, relative, funcs, name, start, tables):
    obj, code, fields = funcs[name]
    target = im.body(start)
    decoder = C.Cs(C.CS_ARCH_X86, C.CS_MODE_64)
    decoder.detail = True
    insns = list(decoder.disasm(target, start))
    require(sum(i.size for i in insns) == len(target), 'decode')
    by_end = {i.address+i.size-start: i for i in insns}
    ops = []
    for f, (kind, arg) in fields:
        off = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        ins = by_end[off+4]
        dest = im.operand(start, off)
        op = dict(offset=off, destination=dest, instruction=ins.address)
        if f['kind'] == 4:
            require(kind == 'symbol' and ins.mnemonic == 'call' and ins.bytes[0] == 0xe8, 'direct')
        else:
            require(ins.disp_size == 4 and ins.address+ins.disp_offset == start+off
                    and 'rip' in ins.op_str, 'rip relative')
        if off in tables:
            op.update(tables[off])
        elif kind == 'symbol':
            op['symbol'] = R.short(arg)
            if f['kind'] == 9:
                if arg == 'memcpy':
                    require(dest == C.SLOTS['memcpy'], 'import')
                    ops.append(op)
                    continue
                require(ins.mnemonic == 'call', 'indirect call')
                dest = relative[dest]
                op['pointee'] = dest
            else:
                require(f['kind'] == 4, 'call relocation')
            child = funcs[arg]
            require(C.qualified(child, im.body(dest)), f'helper mismatch at {dest:#x}')
            op.update(target_bytes=len(im.body(dest)), target_sha256=digest(im.body(dest)),
                      object_sha256=digest(child[1]))
        elif kind == 'data':
            _, size, line, col = struct.unpack('<QQII', im.at(dest, 24))
            path = im.at(relative[dest], size)
            require(f['kind'] == 2 and C.rust_location(obj, name, off) == (line, col)
                    and path.endswith(b'/serde_json/src/ser.rs'), 'location')
            op.update(path_va=relative[dest], line=line, column=col)
        else:
            require(kind == 'bytes' and f['kind'] == 2 and R.refers(im, start, off, (kind, arg)),
                    'data bytes')
            op['literal'] = bytes.fromhex(arg).decode('ascii')
        ops.append(op)
    return ops


def measure(im, fdes, relative, entry_folder, map_folder):
    records, bodies = [], bytearray()
    text, = [s for s in im.sections if s['name'] == '.text']
    for folder, select in [(entry_folder, entries), (map_folder, collector)]:
        exe, linked, funcs = C.load(folder)
        ef = C.frames(exe)
        for start, name, witness in select(im, funcs):
            key = LABELS[start]
            size = SIZES[start]
            _, code, fields = funcs[name]
            target = im.body(start)
            address, length = linked[name]
            require(text['address'] <= start < im.ends[start] <= text['address']+text['size']
                    and im.ends[start] == start+size and len(code) == length == size, 'extent')
            frame = C.link.frame(exe, ef[address], size)
            require(frame == C.link.frame(im.data, fdes[start], size), 'CIE and CFI')
            tables = {}
            if start in OFFSETS:
                refs = [(g, w) for g, w in fields if g['offset'] in OFFSETS[start]]
                tables = {r['offset']: r for r in digit_pairs(im, exe, address, start, refs)}
            ops = operands(im, relative, funcs, name, start, tables)
            count = len(ops)
            masks = [f for f, _ in fields]
            raw = compare(code, target, masks)
            require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == size-4*count, 'mask')
            fixed = set(range(size)) - {f['offset']+j for f in masks for j in range(4)}

            def valid(data):
                return (len(data) == size and all(data[i] == code[i] for i in fixed)
                        and all(start+op['offset']+4+struct.unpack_from('<i', data, op['offset'])[0]
                                == op['destination'] for op in ops))

            require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
            for i in range(size):
                changed = bytearray(target)
                changed[i] ^= 1
                require(not valid(changed), 'corruption')
            for i in range(count):
                require(not compare(code, target, masks[:i]+masks[i+1:])['relocation_qualified'], 'omission')
            print(hex(start), hex(start+size), key, 'raw', raw['raw_equal_bytes'],
                  'fixed', raw['non_relocation_bytes'], 'fields', count)
            records.append(dict(start=start, end=start+size, key=key, witness=witness,
                                symbol=R.short(name), source_offset=len(bodies),
                                source_body_sha256=digest(code), target_sha256=digest(target),
                                frame=frame, comparison=raw, relocations=masks, operands=ops))
            bodies.extend(code)
    require([r['start'] for r in records] == list(SIZES), 'one per VA')
    require(len({r['target_sha256'] for r in records}) == len(SIZES), 'distinct target bodies')
    return dict(target_sha256=R.SHA, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=5)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(len({p.resolve() for p in args.builds}) == 5, 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes = C.frames(im.data)
    relative = C.dynamics(im)
    _, _, control = C.load(args.builds[4])
    generic, _ = choose(im, control, 0x53b1db1, 0x512fb60, 'u', [766, 1071])
    require(C.qualified(control[callee(generic, 0x1da, 'collect_seq')], im.body(0x500c2d0)),
            'direct collector control')
    print('Original 3 units, u writer 766 vs 293, collector matches directly')
    doc, data = measure(im, fdes, relative, args.builds[0], args.builds[2])
    require((doc, data) == measure(im, fdes, relative, args.builds[1], args.builds[3]), 'independent builds')
    rows = doc['records']
    print('bytes', len(data), 'raw', sum(r['comparison']['raw_equal_bytes'] for r in rows),
          'fixed', sum(r['comparison']['non_relocation_bytes'] for r in rows))
    print('Equal CIE/CFI, no LSDA. Rejected all single-byte XOR-1 mutations, omitted fields and +/-1 lengths.')
    for file, blob in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', data)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
        print(file, digest(blob))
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
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
            source_kind='Rust serde/serde_json generic from RE-010 serializer harness',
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
