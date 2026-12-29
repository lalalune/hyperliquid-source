"""RE-011 #3922. Compare two HeaderMap storage clones, node #115. MIT."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT/'research/work-items'
VENDOR = ITEMS/'RE-002-i3929-http-crypto-vendor-wave1/harness'
sys.path.insert(0, str(ITEMS/'RE-011-i3922-outer-cancel'))
from check_outer import (digest, direct, extractor_tables, measure, place, qualified,
                         readers, registry, require, unwind)

CACHE = ROOT/'work/j75/ax'
BIN, DOC = HERE/'clones.bin', HERE/'records.json'
POLL, BUCKET, EXTRA = 0x2b77ef0, 0x2321560, 0x2323950
LABEL = {BUCKET: 'HeaderMap bucket vector clone', EXTRA: 'HeaderMap extra value vector clone'}
DROPS = {BUCKET: 0x22fb5f0, EXTRA: 0x22fc8e0}
TYPE = {BUCKET: 'Bucket', EXTRA: 'ExtraValue'}
GOT = {0x64df480: ('_rjem_malloc', 0x6355830), 0x64df498: ('handle_error', 0x141e264),
       0x64df4a0: ('_rjem_sdallocx', 0x635de30),
       0x64df4c0: ('panic_in_cleanup', 0x1680cab)}
RESUME = 0x63f0a50
HTTP = '0409d2f607f22df0a908a966de8c59ea6ab5e730dbdf7b540330d1d7410629d6'


def library(crate):
    deps = CACHE/'release/deps'
    candidates = list(deps.glob(f'lib{crate}-*.rlib'))
    if crate in ('http', 'hyper'):
        candidates = [p for p in candidates if f'/{crate}-0.' in
                      p.with_name(p.name[3:-5]+'.d').read_text(encoding="utf-8")]
    path, = candidates
    return path


def prepare(folder):
    # Copy the locked, licensed source. Only expose the two private types.
    dep = library('http')
    path = Path(dep.with_name(dep.name[3:-5]+'.d').read_text(encoding="utf-8").splitlines()[0].split()[1])
    root = path.parent.parent
    require(root.name == 'http-0.2.12', 'http version')
    src = sorted(root.glob('src/**/*.rs'))
    tree = b''.join(str(f.relative_to(root)).encode()+b'\0'+hashlib.sha256(f.read_bytes()).digest()
                    for f in src)
    require(digest(tree) == HTTP, 'http source hash')
    shutil.copytree(root/'src', folder/'src')
    p = folder/'src/header/map.rs'
    s = p.read_text(encoding="utf-8")
    for name in TYPE.values():
        key = f'struct {name}<T> {{'
        require(s.count(key) == 1, 'type declaration')
        s = s.replace(key, 'pub '+key)
    p.write_text(s, encoding="utf-8")
    with (folder/'src/header/mod.rs').open('a') as f:
        f.write('\npub use self::map::{Bucket,ExtraValue};\n')
    args = ['rustc', '+1.95.0', '--edition=2018', '-O', '-Coverflow-checks=yes',
            '--cap-lints=allow', '--crate-name=http', '--crate-type=rlib',
            '-L', f'dependency={CACHE}/release/deps']
    for crate in ('fnv', 'itoa', 'bytes'):
        args.extend(['--extern', f'{crate}={library(crate)}'])
    sp.run([*args, 'src/lib.rs'], cwd=folder, check=True)


def build(folder, units, caller=False):
    name = 'headers' if caller else 'real'
    out = folder/str(units)
    out.mkdir()
    args = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            f'-Ccodegen-units={units}', '-L', f'dependency={CACHE}/release/deps']
    for crate in (['axum', 'http', 'tikv_jemallocator', 'hyper'] if caller else ['tikv_jemallocator']):
        args.extend(['--extern', f'{crate}={library(crate)}'])
    if not caller:
        args.extend(['--extern', f'http={folder}/libhttp.rlib'])
    sp.run([*args, '-Clto=thin', '-Clinker=true', '-Csave-temps', HERE/f'{name}.rs'],
           cwd=out, check=True)
    funcs, objects = {}, []
    for path in sorted(out.glob(f'{name}.{name}.*rcgu.o')):
        obj = unwind.Object(path.read_bytes())
        objects.append(obj)
        for names, sec, pos, n in obj.functions():
            if any('HeaderMap$GT$18from_request_parts28_' in sym for sym in names):
                addr = POLL
            elif any('vec..Vec' in sym and '5clone17h' in sym for sym in names):
                symbols = [obj.symbol(idx) for _, idx, _ in obj.relocations(sec).values()]
                addr, = [a for a, ty in TYPE.items() if any('map..'+ty+'$LT$' in s for s in symbols)]
            else:
                continue
            require(addr not in funcs and pos == 0, 'ambiguous object')
            funcs[addr] = obj, names, sec, pos, n
    require(set(funcs) == set(TYPE) | ({POLL} if caller else set()), 'incomplete build')
    return funcs, objects


def compare(t, image, a, func):
    obj, _, sec, _, size = func
    row, body, code = measure(func, a, image, t)
    fields = row['relocations']
    refs = [0x64df480, 0x64df498, DROPS[a], RESUME, 0x64df4c0]
    if a == BUCKET:
        refs.append(0x64df4c0)
    for field, ref in zip(fields, refs, strict=True):
        k = field['offset']
        kind, idx, add = obj.relocations(sec)[k]
        sym = obj.symbol(idx)
        require(body[k:k+4] == bytes(4) and add == -4, 'operand')
        if ref in GOT:
            label, dest = GOT[ref]
            require(kind == 9 and label in sym and int(t.slots[ref], 16) == dest, 'GOT')
        else:
            dest = ref
            label = '_Unwind_Resume' if ref == RESUME else 'map..'+TYPE[a]+'$LT$'
            require(kind == 4 and label in sym, 'direct reference')
        field.update(symbol=sym, reference=ref, destination=dest)
    require(place(a, body, fields) == code and not qualified(body[:-1], code, fields), 'extent or placement')
    for i, f in enumerate(fields):
        require(not qualified(body, code, fields[:i]+fields[i+1:]), 'omitted field')
        bad = fields.copy()
        bad[i] = dict(f, reference=f['reference']+8)
        changed = place(a, body, bad)
        require(qualified(body, changed, fields) and changed != code, 'redirect')
    peers = [x for x, f in t.fdes.items() if f['end']-x == size]
    twins = sorted(x for x in peers if qualified(body, t.body(x, size), fields))
    require(twins == [a], 'nonunique target')
    frame = t.frame(a)
    row.update(same_length=len(peers), masked_matches=twins, placed_sha256=digest(code),
               cfa=frame['cfa'].hex(), lsda_hex=frame['lsda'].hex(),
               drop_end=t.fdes[DROPS[a]]['end'])
    return row, body


def cleanup(t, image, rows, objects):
    # The two Bucket vector destructors share a body and a drop destination.
    # Each direct call site determines which copy was linked.
    symbols = {}
    for obj in objects:
        for names, sec, pos, n in obj.functions():
            for sym in names:
                symbols[sym] = (obj, names, sec, pos, n)
    edges = {
        0x22fb5f0: [0x23249b0, 0x64df4a0, 0x64df4a0, RESUME],
        0x2a96730: [0x23249b0, 0x64df4a0, 0x64df4a0, RESUME],
        0x22fc8e0: [0x64df4a0, 0x64df4a0, RESUME, 0x64df4c0],
        0x23249b0: [0x64df4c0, 0x2312a10, RESUME, 0x64df4c0],
        0x2312a10: [RESUME, 0x64df4c0],
    }
    roots = {f['reference']: f['symbol'] for row in rows for f in row['relocations']
             if f['reference'] in edges}
    roots[0x2a96730] = roots[0x22fb5f0]
    records = []
    for a, refs in edges.items():
        func = symbols[roots[a]]
        obj, _, sec, pos, _ = func
        row, body, code = measure(func, a, image, t)
        for field, ref in zip(row['relocations'], refs, strict=True):
            kind, idx, add = obj.relocations(sec)[pos+field['offset']]
            sym = obj.symbol(idx)
            require(add == -4 and kind == (9 if ref in GOT else 4), 'cleanup RELA')
            if ref in edges:
                require(roots.setdefault(ref, sym) == sym, 'inconsistent cleanup')
            elif ref in GOT:
                label, dst = GOT[ref]
                require(label in sym and int(t.slots[ref], 16) == dst, 'cleanup slot')
            else:
                require(ref == RESUME and '_Unwind_Resume' in sym, 'cleanup resume')
            field.update(symbol=sym, reference=ref)
        require(place(a, body, row['relocations']) == code, 'cleanup placement')
        row['body_hex'] = body.hex()
        records.append(row)
    return records


def rebuild(t, image):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        folder = Path(tmp)
        prepare(folder)
        funcs, objects = build(folder, 2)
        rows, blob = [], bytearray()
        for a in TYPE:
            row, b = compare(t, image, a, funcs[a])
            row['source_offset'] = len(blob)
            blob.extend(b)
            rows.append(row)
        return rows, bytes(blob), cleanup(t, image, rows, objects)
def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    current = registry.load()['windows']
    additions = []
    for index, row in enumerate(rows):
        a, end = row['start'], row['end']
        key = f'node115-i3922-header-clones-{a:x}'
        for w in current:
            if w['target'] == 'node115' and w['start'] < end and a < w['end']:
                require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                        f"overlap {w['id']}")
        additions.append(dict(id=key, component='evm-rpc', target='node115', start=a, end=end,
            dependency='rust-alloc',
            label=f'{LABEL[a]} ({a:#x})', target_body_sha256=row['target_body_sha256'],
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with http 0.2.12 Bucket and ExtraValue exposed for Vec::clone',
            boundary_basis='Complete ELF FDE and object function, direct caller and LSDA in replay.py',
            evidence=proof, relocations=dict(path=proof, pointer=['records', index, 'relocations'])))
    registry.upsert_windows(additions, shard='research/byte-windows/fp-evm-rpc.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def witness(t, image):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        funcs, _ = build(Path(tmp), 16, True)
    row, body, code = measure(funcs[POLL], POLL, image, t)
    obj, _, sec, _, _ = funcs[POLL]
    refs = [0x64df498, 0x64df480, 0x64df508, BUCKET, EXTRA, 0x644aeb8, 0x64e1368,
            0x64e1360, 0x2a96730, 0x64df4c0, RESUME, 0x64df4a0, RESUME, RESUME]
    for field, ref in zip(row['relocations'], refs, strict=True):
        k = field['offset']
        kind, idx, add = obj.relocations(sec)[k]
        require(add == -4, 'caller addend')
        field.update(reference=ref)
        if ref in TYPE:
            require(kind == 4 and obj.symbol(idx) in funcs[ref][1], 'clone name')
            require(direct(image, POLL, ref, 1) == [POLL+k-1], 'caller xref')
        if ref == 0x644aeb8:
            data = obj.syms[idx][2]
            _, length, line, column = struct.unpack('<QQII', obj.section(data))
            _, path, bias = obj.relocations(data)[0]
            name = obj.section(obj.syms[path][2])[bias:bias+length]
            suffix = b'/src/extract/request_parts.rs'
            ptr = int(t.slots[ref], 16)
            _, size, line2, column2 = struct.unpack_from('<QQII', t.data, t._offset('.data.rel.ro', ref))
            off = t._offset('.rodata', ptr)
            require(name.endswith(b'/axum-core-0.3.4'+suffix) and
                    t.data[off:off+size].endswith(b'/axum-core'+suffix), 'source file')
            require((line, line2, column, column2) == (69, 69, 5, 92), 'location drift')
            row['location'] = dict(path_suffix=suffix.decode(), line=line, compiled_column=column,
                                   target_column=column2, target_path_va=ptr)
    require(place(POLL, body, row['relocations']) == code, 'caller fields')
    negatives = []
    for a in TYPE:
        o, names, s, pos, n = funcs[a]
        b, mask = o.body(s, pos, n)
        require(n == (677 if a == BUCKET else 377) and n != image.fdes[a]-a, 'guard control')
        negatives.append(dict(start=a, symbol=names[0], compiled=n, sha256=digest(b),
                              fields=mask, bytes_hex=b.hex()))
    return row, negatives


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.environ['RAYON_NUM_THREADS'] = '4'
    compiler = sp.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    t, image = unwind.load_target(), readers.Image()
    require(digest(t.data) == readers.SHA, 'node #115')
    print(HERE.name, 'Linux x86-64 node #115', readers.SHA, compiler)
    table = extractor_tables(t)[1]
    require(table['poll'] == POLL and table['state'] == 4, 'header table')
    sp.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--lib', '-j4',
            '-p', 'hl_i3929_hcw1_b', '--manifest-path', VENDOR/'Cargo.toml',
            '--target-dir', CACHE], check=True)
    rows, blob, drops = rebuild(t, image)
    require(rebuild(t, image) == (rows, blob, drops), 'repeat compilation')
    caller, controls = witness(t, image)
    for row, control in zip(rows, controls, strict=True):
        a = row['start']
        print(hex(a), hex(row['end']), row['end']-a, 'raw', row['raw_equal_bytes'],
              'outside', row['non_relocation_bytes'], 'RELA', len(row['relocations']),
              'LSDA sites', len(row['sites']), 'unique among', row['same_length'],
              'same-length FDEs, caller-build negative', control['compiled'])
    print('excluded cleanup', [(hex(r['start']), r['end']-r['start']) for r in drops])
    print('excluded HeaderMap poll', hex(POLL), 'raw', caller['raw_equal_bytes'],
          'source line 69, column 5 vs 92')
    print('two builds agree', digest(blob))
    print('opcode, short extent and omitted fields rejected. Redirection fails placement.')
    inputs = [HERE/'real.rs', HERE/'headers.rs', VENDOR/'Cargo.lock', VENDOR/'Cargo.toml',
              VENDOR/'crate_b/Cargo.toml', VENDOR/'crate_b/src/lib.rs']
    doc = dict(packet=HERE.name, target_sha256=readers.SHA, issue=3922, compiler=compiler,
               http_source_sha256=HTTP, inputs={str(p.relative_to(VENDOR) if VENDOR in p.parents
                                                else p.name): digest(p.read_bytes()) for p in inputs},
               records=rows, excluded_drops=drops, excluded_poll=caller, controls=controls, table=table)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(blob)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == blob, 'packet drift')
    if args.register:
        register(rows)


if __name__ == '__main__':
    main()
