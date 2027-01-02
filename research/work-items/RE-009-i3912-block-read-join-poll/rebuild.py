"""RE-009 #3912. Rebuild two JoinHandle polls with modeled outputs (0x2e4b3d0, 0x2e4b110). MIT."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(HERE.parent / 'RE-011-i3922-estimate-worker'))
sys.path.insert(0, str(HERE.parent / 'RE-011-i3922-simulation-joins'))
from worker import byte_progress, digest, direct, name, readers, registry, require, unwind
import rebuild as joins

DEPS = HERE.parent / 'RE-002-node115-tokio-driver-link/probe'
CACHE = ROOT / 'work/block-read-join'
INPUTS = [DEPS/'Cargo.toml', DEPS/'Cargo.lock', DEPS/'src/main.rs', HERE/'probe.rs']
DOC, BIN = HERE/'records.json', HERE/'bodies.bin'
COMMON = [(2, 'destroy', 0x5cdf410), (9, 'register', 0x64e0510), (2, 'anon.', 0x64c6648), (9, 'defer', 0x64e0520)]
TARGETS = {
    0x2e4b3d0: dict(marker='5Block', result=0x2ded1b0, caller=0x2a191e0, component='storage', key='block-read-join',
                    label='tokio (1.54.1) JoinHandle::poll for the db/src/block_reader.rs task output (992-byte layout stand-in; drop callee 0x2ded1b0 not matched)',
                    edges=[(22, 'CONTEXT', -0x1130), (2, 'destroy', 0x26a05f0), (9, 'register', 0x64e0510),
                           (9, 'memcpy', 0x64df508), *COMMON, (4, '4Poll', 0x2ded1b0)]),
    0x2e4b110: dict(marker='2Kv', result=0x2df4850, caller=0x2ae27c0, component='node-runtime', key='evm-kvs-join',
                    label='tokio (1.54.1) JoinHandle::poll for a node/src/evm_kvs.rs task output (72-byte, 69-tag layout stand-in; drop callee 0x2df4850 not matched)',
                    edges=[(22, 'CONTEXT', -0x1130), (2, 'destroy', 0x26a05f0), (9, 'register', 0x64e0510),
                           (22, 'CONTEXT', -0x1130), *COMMON, (4, '4Poll', 0x2df4850)]),
}
TAIL = [(9, 'RestoreOnPending', 0x64e0528), (4, '4Poll', None), (4, '_Unwind_Resume', 0x63f0a50), (9, 'panic_in_cleanup', 0x64df4c0)]


def build(control=False):
    deps = CACHE/'release/deps'
    args = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
            '-Csymbol-mangling-version=v0', '-L', f'dependency={deps}']
    for crate in ('tokio', 'tikv_jemallocator'):
        lib, = sorted(deps.glob(f'lib{crate}-*.rlib'))
        args.extend(['--extern', f'{crate}={lib}'])
    args += ['-Ccodegen-units=16', '-Clto=thin', '-Csave-temps', '-Clinker=true']
    if control:
        args += ['--cfg', 'control']
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        folder = Path(tmp)
        (folder/'probe.rs').write_bytes((HERE/'probe.rs').read_bytes())
        subprocess.run([*args, 'probe.rs'], cwd=folder, check=True)
        funcs = {}
        for path in sorted(folder.glob('probe.probe.*rcgu.o')):
            obj = unwind.Object(path.read_bytes())
            for names, sec, pos, size in obj.functions():
                n = names[0]
                hit = [(c, x) for c, x in TARGETS.items() if x['marker'] in n]
                if len(hit) != 1:
                    continue
                c, x = hit[0]
                if '10JoinHandle' in n and '4poll' in n:
                    a = c
                elif '4Poll' in n and 'drop_in_place' in n:
                    a = x['result']
                else:
                    continue
                require(a not in funcs and pos == 0, 'duplicate or interior function')
                funcs[a] = obj, n, sec, pos, size
        require(set(funcs) == {k for c, x in TARGETS.items() for k in (c, x['result'])}, 'missing join function')
        return funcs


def compare_one(t, funcs, a, offset):
    """Adapted from RE-011-i3922-simulation-joins/rebuild.py compare() for one poll."""
    spec = TARGETS[a]
    edges = spec['edges'] + [(k, f, spec['result'] if r is None else r) for k, f, r in TAIL]
    obj, sym, sec, pos, size = funcs[a]
    b, mask = obj.body(sec, pos, size)
    end = t.fdes[a]['end']
    target = t.body(a, end-a)
    fields = []
    for (off, width), (expected, fragment, ref) in zip(mask, edges, strict=True):
        i = off + width - 4
        kind, idx, add = obj.relocations(sec)[pos+i]
        symbol = obj.symbol(idx)
        require((kind, add, width) == (expected, -4, 7 if kind == 22 else 4)
                and fragment in symbol and b[i:i+4] == bytes(4), f'operand {i} {symbol}')
        if ref == spec['result']:
            require(symbol == funcs[ref][1], 'wrong call result')
        f = dict(offset=i, kind=kind, addend=add, symbol=symbol, reference=ref,
                 destination=joins.GOT.get(ref, ref))
        if kind == 22:
            f['relaxation'] = 'gottpoff-ie-le'
        fields.append(f)
    stats = byte_progress.compare(b, target, fields)
    require(stats['relocation_qualified'] and joins.place(a, b, fields) == target, 'placement')
    want, got = t.frame(a), obj.frame(sec, pos)
    mode = unwind.cause(got, want)
    require(mode in ('equal', 'padding') and got['sites'] == want['sites']
            and got['filters'] == want['filters'] and got['range'] == size, 'unwind')
    peers = [x for x, r in t.fdes.items() if r['end']-x == size]
    twins = [x for x in peers if joins.qualified(b, t.body(x, size), fields)]
    require(a in twins, 'missing target')
    require(not joins.qualified(b[:-1], target, fields) and not joins.qualified(b, target, fields[1:])
            and not joins.qualified(bytes([b[0]^1])+b[1:], target, fields), 'corruption')
    for i, f in enumerate(fields):
        bad = list(fields)
        bad[i] = dict(f, reference=f['reference']+8)
        changed = joins.place(a, b, bad)
        require(changed != target and joins.qualified(b, changed, fields), 'redirect control')
        if f['kind'] == 22:
            invalid = bytearray(target)
            invalid[f['offset']-1] ^= 1
            require(not joins.qualified(b, invalid, fields), 'changed TLS register')
    row = dict(start=a, end=end, fde=t.fdes[a], symbol=name(sym), source_offset=offset,
               source_body_sha256=digest(b), target_body_sha256=digest(target),
               placed_sha256=digest(joins.place(a, b, fields)), relocations=fields,
               same_length=len(peers), masked_matches=twins, unwind=mode,
               cfa=want['cfa'].hex(), object_cfa=got['cfa'].hex(), sites=want['sites'],
               filters=want['filters'], lsda=want['lsda'].hex(), **stats)
    r = spec['result']
    dobj, dsym, dsec, dpos, dsize = funcs[r]
    db, _ = dobj.body(dsec, dpos, dsize)
    bound = dict(start=r, end=t.fdes[r]['end'], compiled=dsize, symbol=name(dsym),
                 source_sha256=digest(db), target_sha256=digest(t.body(r, t.fdes[r]['end']-r)))
    return row, b, bound


def compare(t, funcs):
    rows, blob, bounds = [], bytearray(), []
    for a in TARGETS:
        row, b, bound = compare_one(t, funcs, a, len(blob))
        rows.append(row); blob.extend(b); bounds.append(bound)
    return rows, bytes(blob), bounds


def register(rows):
    source, proof = [str(p.relative_to(ROOT)) for p in (BIN, DOC)]
    current = registry.load()['windows']
    additions = []
    for index, row in enumerate(rows):
        a, end = row['start'], row['end']
        spec = TARGETS[a]
        key = f'node115-i3912-{spec['key']}-{a:x}'
        for w in current:
            if w['target'] == 'node115' and w['start'] < end and a < w['end']:
                require(w['id'] == key and w['source']['body_sha256'] == row['source_body_sha256'],
                        f'overlap {w['id']}')
        additions.append(dict(id=key, component=spec['component'], target='node115', start=a, end=end,
            dependency='vendored-crates', label=f'{spec['label']} ({a:#x})',
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            source_kind='rustc 1.95.0 ThinLTO with Tokio 1.53.1 and a modeled task output layout',
            boundary_basis='Complete ELF FDE and object function, direct caller and LSDA in rebuild.py',
            evidence=proof, relocations=dict(path=proof, pointer=['records', index, 'relocations'])))
    registry.upsert_windows(additions, shard='research/byte-windows/dep-vendored-crates-06.json',
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    os.environ['RAYON_NUM_THREADS'] = '4'
    t = unwind.load_target()
    joins.check_image(t)
    image = readers.Image()
    calls = []
    for a, spec in TARGETS.items():
        calls.append(dict(caller=spec['caller'], dest=a, sites=direct(image, spec['caller'], a, 1)))
        calls.append(dict(caller=a, dest=spec['result'], sites=direct(image, a, spec['result'], 2)))
    compiler = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    print(HERE.name, 'Linux x86-64 node #115', readers.SHA, compiler)
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j4',
                    '--manifest-path', DEPS/'Cargo.toml', '--target-dir', CACHE], check=True)
    rows, body, bounds = compare(t, build())
    require((rows, body, bounds) == compare(t, build()), 'second build')
    negative = build(True)
    for r in rows:
        a = r['start']
        o, _, sec, pos, n = negative[a]
        bad, mask = o.body(sec, pos, n)
        code = t.body(a, r['bytes'])
        if n != len(code):
            r['control'] = dict(sha256=digest(bad), length=n, differences='length')
        else:
            stats = byte_progress.compare(bad, code, r['relocations'])
            require(not stats['relocation_qualified'], 'control accepted')
            r['control'] = dict(sha256=digest(bad), length=n, differences=stats['non_relocation_difference_offsets'])
        print(hex(a), hex(r['end']), r['bytes'], 'raw', r['raw_equal_bytes'], 'outside', r['non_relocation_bytes'],
              'fields', len(r['relocations']), 'unwind', r['unwind'], 'sites', len(r['sites']),
              'matches', list(map(hex, r['masked_matches'])), 'of', r['same_length'],
              'control', r['control']['length'], 'bytes, differences', r['control']['differences'])
    for r in bounds:
        print('excluded', hex(r['start']), r['compiled'], 'versus', r['end']-r['start'])
    print('two builds agree', digest(body))
    print('short body, opcode, omitted field and wrong TLS register rejected')
    print('all single-reference redirects pass masks and fail placement')
    doc = dict(packet=HERE.name, issue=3912, components=sorted({x['component'] for x in TARGETS.values()}),
               target_sha256=readers.SHA, compiler=compiler,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in INPUTS},
               records=rows, boundaries=bounds, calls=calls)
    raw = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    if args.write:
        DOC.write_bytes(raw)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == raw and BIN.read_bytes() == body, 'packet drift')
    if args.register:
        register(rows)


if __name__ == '__main__':
    main()
