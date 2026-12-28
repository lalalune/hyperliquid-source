"""RE-011 #3922. Compare request cancellation glue, Linux x86-64. MIT."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-011-i3922-estimate-worker'))
from worker import byte_progress, digest, direct, measure, readers, registry, require, unwind

DEPS = ITEMS/'RE-011-i3922-evm-rpc-server-macro'
CACHE = ROOT/'work/j66/deps'
DOC, BIN = HERE/'records.json', HERE/'lookup.bin'
SUPPORT = ITEMS/'RE-011-i3922-router-captures/support.rs'
INPUTS = [SUPPORT, DEPS/'Cargo.toml', DEPS/'Cargo.lock', DEPS/'src/lib.rs', HERE/'lookup.rs']
SINGLE, BATCH = 0x2e065d0, 0x2e060b0
PARENT = 0x2df60f0
HEADERS, IO, METHODS, ERROR = 0x2df93d0, 0x2df7230, 0x2dfdf20, 0x2ddd5b0
DATA, LIMIT = 0x64e86c0, 0x64e86c8
LABEL = {PARENT: 'RPC lookup branch and capture cancellation', SINGLE: 'RPC single lookup cancellation', BATCH: 'RPC batch lookup cancellation'}
REQUEST, RESULT, BUILDER, ITEMS_DROP = 0x2dfb120, 0x2dd99f0, 0x2e00fb0, 0x2e02990
FREE, PANIC, RESUME, TABLE = 0x64df4a0, 0x64df4c0, 0x63f0a50, 0x2a030a0
GOT = {DATA: 0x5a8b480, LIMIT: 0x5a8c0f0, FREE: 0x635de30, PANIC: 0x1680cab}
EDGES = {
    PARENT: [SINGLE, BATCH, FREE, FREE, HEADERS, DATA, LIMIT, IO, FREE, FREE, HEADERS,
             DATA, LIMIT, METHODS, FREE, DATA, LIMIT, METHODS, ERROR, FREE, HEADERS,
             DATA, LIMIT, METHODS, DATA, LIMIT, METHODS, RESUME, PANIC],
    SINGLE: [FREE, REQUEST, RESULT, FREE, REQUEST, RESULT, RESUME, PANIC],
    BATCH: [SINGLE, FREE, FREE, TABLE, FREE, FREE, FREE, FREE, FREE, FREE,
            BUILDER, ITEMS_DROP, RESUME, PANIC],
}
PARTS = {PARENT: 'drop_in_place$LT$lookup..route..',
         HEADERS: 'drop_in_place$LT$http..header..map..HeaderMap',
         IO: 'drop_in_place$LT$std..io..error..Error',
         METHODS: 'drop_in_place$LT$jsonrpsee_core..server..rpc_module..Methods',
         ERROR: 'drop_in_place$LT$core..result..Result$LT$alloc..vec..Vec$LT$$RF$$u5b$u8$u5d$$GT$$C$alloc..boxed..Box$LT$lookup..Invalid',
         SINGLE: 'drop_in_place$LT$lookup..lookup..', BATCH: 'drop_in_place$LT$lookup..batch..',
         REQUEST: 'drop_in_place$LT$jsonrpsee_types..request..Request',
         RESULT: 'drop_in_place$LT$core..result..Result$LT$jsonrpsee_types..request..Request',
         BUILDER: 'drop_in_place$LT$jsonrpsee_core..server..method_response..BatchResponseBuilder',
         ITEMS_DROP: 'drop_in_place$LT$alloc..vec..Vec$LT$lookup..Item'}
HELPERS = {DATA: 'drop_slow', LIMIT: 'drop_slow', FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume', TABLE: 'RawTable'}


def build(control=False):
    deps = CACHE/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            '-Ccodegen-units=16', '-L', f'dependency={deps}']
    args.extend(['--extern', 'support=libsupport.rlib'])
    for crate in ('jsonrpsee_core', 'http', 'serde_json', 'jsonrpsee_types', 'tikv_jemallocator'):
        lib, = deps.glob(f'lib{crate}-*.rlib')
        args.extend(['--extern', f'{crate}={lib}'])
    args.extend(['-Clto=thin', '-Clinker=true', '-Csave-temps',
                 '-Cllvm-args=-inline-cold-callsite-threshold=60'])
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        (folder/'support.rs').write_bytes(SUPPORT.read_bytes())
        subprocess.run([*args[:5], '--crate-type=rlib', 'support.rs'], cwd=folder, check=True)
        source = (HERE/'lookup.rs').read_text(encoding="utf-8")
        if control:
            source = source.replace('column: usize,', 'column: usize, offset: usize,')
            source = source.replace('column: e.column(),', 'column: e.column(), offset: bytes.len(),')
            source = source.replace('let name = black_box(request.method.as_ref());',
                                    'let name = request.method.as_ref();')
            source = source.replace('black_box(name);', '').replace('[u64; 4]', '[u64; 5]').replace('[0; 4]', '[0; 5]')
        (folder/'lookup.rs').write_text(source, encoding="utf-8")
        subprocess.run([*args, 'lookup.rs'], cwd=folder, check=True)
        funcs = {}
        for path in folder.glob('lookup.lookup.*rcgu.o'):
            o = unwind.Object(path.read_bytes())
            for names, sec, pos, size in o.functions():
                for a, part in PARTS.items():
                    if any(part in n for n in names):
                        require(a not in funcs and pos == 0, 'duplicate or interior body')
                        funcs[a] = o, names, sec, pos, size
        require(set(funcs) == set(PARTS), f'missing symbols {set(PARTS)-set(funcs)}')
        return funcs


def qualified(b, code, fields):
    try:
        return byte_progress.compare(b, code, fields)['relocation_qualified']
    except ValueError:
        return False


def place(a, b, fields):
    out = bytearray(b)
    for f in fields:
        i = f['offset']
        struct.pack_into('<i', out, i, f['reference']-a-i-4)
    return bytes(out)


def compare(t, image, funcs):
    rows, support, blob = [], [], bytearray()
    for a, refs in EDGES.items():
        row, b, code = measure(funcs[a], a, image, t)
        obj, names, sec, pos, size = funcs[a]
        fields = row['relocations']
        for field, ref in zip(fields, refs, strict=True):
            i = field['offset']
            kind, idx, add = obj.relocations(sec)[pos+i]
            sym = obj.symbol(idx)
            require(kind == (9 if ref in GOT else 4) and add == -4 and b[i:i+4] == bytes(4), 'RELA')
            require(sym in funcs[ref][1] if ref in funcs else HELPERS[ref] in sym, sym)
            field.update(reference=ref, destination=GOT.get(ref, ref), symbol=sym)
        if a == PARENT:
            arcs = [{f['symbol'] for f in fields if f['reference'] == k} for k in (DATA, LIMIT)]
            require(all(len(x) == 1 for x in arcs) and arcs[0] != arcs[1], 'Arc bindings')
        require(place(a, b, fields) == code and not qualified(b[:-1], code, fields), 'placement and extent')
        for i, f in enumerate(fields):
            require(not qualified(b, code, fields[:i]+fields[i+1:]), 'missing RELA')
            bad = list(fields)
            bad[i] = dict(f, reference=f['reference']+8)
            changed = place(a, b, bad)
            require(code != changed and qualified(b, changed, fields), 'redirect')
        peers = [x for x, frame in t.fdes.items() if frame['end']-x == size]
        twins = sorted(x for x in peers if qualified(b, t.body(x, size), fields))
        require(a in twins, 'target absent')
        want, have = t.frame(a), obj.frame(sec, pos)
        require(unwind.cause(have, want) == 'equal', 'CFA or LSDA')
        row.update(source_offset=len(blob), same_length=len(peers), masked_matches=twins,
                   placed_sha256=digest(code), cfa=want['cfa'].hex(), lsda_hex=want['lsda'].hex())
        rows.append(row)
        blob.extend(b)
    for a in sorted(set(PARTS)-set(EDGES)):
        o, names, sec, pos, n = funcs[a]
        end = t.fdes[a]['end']
        b, mask = o.body(sec, pos, n)
        code = t.body(a, end-a)
        fields = [dict(offset=i, kind=o.relocations(sec)[pos+i][0], addend=-4) for i, width in mask]
        support.append(dict(start=a, end=end, compiled=n, symbol=names[0], source_sha256=digest(b),
                            target_sha256=digest(code), mask_match=qualified(b, code, fields),
                            unwind=unwind.cause(o.frame(sec, pos), t.frame(a))))
    return rows, support, bytes(blob)


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    current = registry.load()['windows']
    additions = []
    for index, row in enumerate(rows):
        a, end = row['start'], row['end']
        key = f'node115-i3922-lookup-drop-{a:x}'
        for w in current:
            if w['target'] == 'node115' and w['start'] < end and a < w['end']:
                require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                        f"overlap {w['id']}")
        additions.append(dict(id=key, component='evm-rpc', target='node115', start=a, end=end,
            dependency='rust-core',
            label=f'{LABEL[a]} ({a:#x})', target_body_sha256=row['target_body_sha256'],
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with jsonrpsee-types Request, BatchResponseBuilder, Methods and modeled lookup lifetimes',
            boundary_basis='Complete ELF FDE and object function, direct caller and LSDA in rebuild.py',
            evidence=proof, relocations=dict(path=proof, pointer=['records', index, 'relocations'])))
    registry.upsert_windows(additions, shard='research/byte-windows/fp-evm-rpc.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.environ['RAYON_NUM_THREADS'] = '4'
    t = unwind.load_target()
    require(digest(t.data) == readers.SHA, 'target')
    image = readers.Image()
    calls = [dict(caller=a, dest=b, sites=direct(image, a, b, 2 if b == 0x2e38640 else 1))
             for a,b in [(0x2dfcbc0, PARENT), (PARENT, BATCH), (PARENT, SINGLE), (BATCH, SINGLE),
                         (0x2e3cb60, 0x2e38640)]]
    # Cross-check the two single-lookup placements from the parent poll and both drop paths.
    parent = 0x270
    batch = parent + 0x118
    single = parent + 0x100
    nested = batch + 0xa0
    anchors = [(0x2e3d459, '4c8dbb', single), (0x2e3e730, '4c8da3', nested),
               (0x2e3d27b, '4c8dbb', batch), (0x2e3d24d, '0fb683', batch + 0x1b9),
               (0x2e3865a, '0fb686', 0xf4), (0x2e3d43a, 'c683', single + 0xf4),
               (0x2e3e70e, 'c683', nested + 0xf4), (0x2dfcd01, '488dbb', parent),
               (0x2df6111, '488dbb', 0x100), (0x2df612c, '488dbb', 0x118)]
    for va, opcode, offset in anchors:
        data = bytes.fromhex(opcode) + struct.pack('<i', offset)
        if opcode == 'c683':
            data += bytes(1)
        require(t.body(va, len(data)) == data, f'parent offset {va:#x}')
    for slot, dest in GOT.items():
        require(int(t.slots[slot], 16) == dest, 'GOT')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    print(HERE.name, 'Linux x86-64 node #115', readers.SHA, compiler)
    subprocess.run(['cargo', '+1.95.0', 'build', '--lib', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', DEPS/'Cargo.toml', '--target-dir', CACHE], check=True)
    rows, support, blob = compare(t, image, build())
    require((rows, support, blob) == compare(t, image, build()), 'clean rebuild')
    controls = build(True)
    for r in rows:
        a = r['start']
        obj, names, sec, pos, n = controls[a]
        bad, mask = obj.body(sec, pos, n)
        fields = [dict(offset=i, kind=obj.relocations(sec)[pos+i][0], addend=-4) for i, width in mask]
        code = t.body(a, r['bytes'])
        require(n == len(code) and [(f['offset'], f['kind']) for f in fields] ==
                [(f['offset'], f['kind']) for f in r['relocations']], 'control fields or size')
        require(not qualified(bad, code, fields), f'negative layout {a:#x}')
        r['negative'] = dict(size=n, sha256=digest(bad), fields=fields)
        if n == len(code):
            diff = byte_progress.compare(bad, code, fields)['non_relocation_difference_offsets']
            r['negative']['differences'] = diff
        print(hex(a), hex(r['end']), LABEL[a], r['bytes'], 'raw', r['raw_equal_bytes'],
              'outside', r['non_relocation_bytes'], 'RELA', len(r['relocations']), 'sites', len(r['sites']),
              'masked matches', list(map(hex,r['masked_matches'])), 'of', r['same_length'],
              'negative size', n, 'differences', r['negative'].get('differences'))
    for row in support:
        print('excluded', hex(row['start']), row['compiled'], 'versus', row['end']-row['start'],
              'mask match', row['mask_match'], 'unwind', row['unwind'])
    print('two builds agree', digest(blob))
    print('short extent, opcode, omitted field and changed layouts rejected')
    print('single-reference redirects pass masking and fail placement')
    doc = dict(packet=HERE.name, issue=3922, component='evm-rpc', target_sha256=readers.SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               records=rows, support=support, calls=calls, anchors=anchors)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, 'packet drift')
    if args.register:
        register(rows)


if __name__ == '__main__':
    main()
