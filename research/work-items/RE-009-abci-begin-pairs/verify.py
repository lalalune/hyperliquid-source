"""RE-009 #3923. Tree input for begin-block user pruning."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'lists', 'research/work-items/RE-009-abci-row-lists/verify.py')
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
from dispatch import Target, compare, require, sha
import unwind_compare_115 as unwind

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
base, fold, prior = lists.base, lists.fold, lists.prior

TREE, BRIDGE = 0x5b790b0, 0x5b3d8e0
DIRECT = {0x5bbd780: 'FnOnce9call_once', 0x5b39ef0: 'bridge_producer_consumer6helper',
          0x5b12050: 'vec..Drain', 0x63f0a50: '_Unwind_Resume'}
GOT = {0x64df498: (0x141e264, 'handle_error'), 0x64df480: (0x6355830, '_rjem_malloc'),
       0x64df830: (0x1680c10, 'unwrap_failed'), 0x64df4a0: (0x635de30, '_rjem_sdallocx'),
       0x64e4e70: (0x5bbc210, 'global_registry'), 0x64df730: (0x1680e60, 'panicking5panic'),
       0x64df4c0: (0x1680cab, 'panic_in_cleanup')}
TARGETS = {
    TREE: [0x64df498, 0x64df480, 0x64a3718, 0x64df830, 0x64a2068, 0x64df830,
           0x64df498, 0x64df4a0, 0x63f0a50],
    BRIDGE: [0x5bbd780, 0x64e4e70, 0x5b39ef0, 0x5b12050, 0x64df4a0, 0x93ed0f,
             0x64bcb00, 0x64df730, 0x5b12050, 0x64df4a0, 0x63f0a50, 0x64df4c0],
}
LOCATION = {0x64a3718: '/btree/navigate.rs:534:47', 0x64a2068: '/btree/navigate.rs:161:36',
            0x64bcb00: '/rayon/src/vec.rs:197:9'}
PEERS = {0x29fc620: 0x29fa380, 0x29fc750: 0x29fbe00, 0x5b3db60: 0x5b38120, 0x5b3dde0: 0x5b3bd10}


def routes(t):
    out = []
    for a, pos, dest in [(0x54b66b0, 0x54b8713-0x54b66b0, 0x929e38),
                         (0x54b66b0, 0x54b8800-0x54b66b0, 0x5b35340),
                         (0x5b35340, 0x167, 0x5942dc0), (0x5942dc0, 0xc2, TREE),
                         (0x5942dc0, 0x145, 0x5428fe0), (0x5428fe0, 0x5d, BRIDGE),
                         (BRIDGE, 0x97, 0x5b39ef0), (0x5942dc0, 0x2cb, 0x4de1240),
                         (0x5943f40, 0xc2, TREE), (0x5943f40, 0x145, 0x5429210),
                         (0x5429210, 0x5d, 0x5b3db60), (0x5b3db60, 0x97, 0x5b38120)]:
        ins, va = base.edges(t, a)[pos]
        require(va == dest and ins.mnemonic == ('lea' if dest == 0x929e38 else 'call'), hex(a))
        out.append(dict(start=hex(a), length=len(t.body(a)), site=hex(ins.address),
                        raw=ins.bytes.hex(), dest=hex(dest)))
    require(t.read(0x929e38, 28) == b'prune_book_empty_user_states', 'step')
    for a in (0x5b39ef0, 0x5b38120):
        raw = t.read(a+0x93, 17)
        require(raw.hex() == '498b4608488b4838480b485075e94d8b26', 'filter')
        out.append(dict(start=hex(a), length=len(t.body(a)), site=hex(a+0x93), raw=raw.hex()))
    return out


def measure(t, image, objs, fs, unit, a, offset):
    code, fields = unit[2:]
    native = t.body(a)
    relocs = prior.rows(fields)
    result = compare(code, native, relocs)
    require(len(code) == len(native) == (784 if a == TREE else 297) and result['relocation_qualified'], result)
    edges = base.edges(t, a)
    require(sorted(edges) == [f[0] for f in fields], 'operand coverage')
    linked, links = bytearray(code), []
    for field, dest in zip(fields, TARGETS[a], strict=True):
        pos, kind, add, ref, *_ = field
        ins, va = edges[pos]
        require(va == dest and add == -4 and code[pos:pos+4] == bytes(4), ref)
        row = dict(offset=pos, instruction=hex(ins.address), target=hex(va),
                   raw=ins.bytes.hex(), symbol=base.parallel.stable(ref))
        if va in DIRECT or va in GOT:
            if va in DIRECT:
                require(kind == 4 and DIRECT[va] in ref, ref)
            else:
                dest, token = GOT[va]
                require(kind == 9 and token in ref and t.relative[va] == dest, ref)
                row['destination'] = hex(dest)
            require(ins.mnemonic == 'call', ref)
            if dest == 0x63f0a50:
                require(prior.imports(t)[dest] == ref, 'unwind import')
            elif dest not in (0x635de30, 0x6355830):
                child = fs[ref.removeprefix('.text.')]
                row.update(source_length=len(child[2]), target_length=len(t.body(dest)),
                           qualifies=prior.qualifies(child[2], t.body(dest), child[3]))

        elif va == 0x93ed0f:
            obj, idx, off = base.parallel.prior.data(objs, unit[0], *field[3:])
            text = b'assertion failed: vec.capacity() - start >= len'
            require(kind == 2 and ins.mnemonic == 'lea' and
                    obj.read(idx)[off:] == text == t.read(va, len(text)), 'assertion')
            row['text'] = text.decode()
        else:
            require(kind == 2 and ins.mnemonic == 'lea' and va in LOCATION, ref)
            bound = base.parallel.bind_constant(t, objs, unit, field, va)
            require(bound['location'].endswith(LOCATION[va]), bound)
            row.update(location=base.parallel.crate_path(bound['location']), path_address=hex(t.relative[va]))
        links.append(row)
        struct.pack_into('<i', linked, pos, va-a-pos-4)
    require(linked == native, 'placement')
    src, dst = base.frame(unit), image.frame(a)
    require((src['personality'], dst['personality']) == ('rust_eh_personality', '0x5cad7b0'), 'personality')
    status = unwind.cause(dict(src, personality=dst['personality']), dst)
    require(status == ('padding' if a == TREE else 'equal') and src['lsda'] == dst['lsda'], (hex(a),status,src,dst))
    require(src['cfa'] == dst['cfa'] + bytes(4 if a == TREE else 0), 'CFI tail')
    mask = {p+i for p in edges for i in range(4)}
    for pos in range(len(native)):
        corrupt = bytearray(native)
        corrupt[pos] ^= 1
        require(compare(code, corrupt, relocs)['relocation_qualified'] == (pos in mask)
                and linked != corrupt, 'mutation')

    hits = sorted(x for x,f in t.fdes.items() if f['end']-x == len(native)
                  and prior.qualifies(code, t.body(x), fields))
    require(hits == ([TREE] if a == TREE else sorted([BRIDGE, *PEERS])), hits)
    swaps = []
    if a == BRIDGE:
        for peer, dest in PEERS.items():
            other = base.edges(t, peer)
            require(other.keys() == edges.keys() and other[0x97][1] == dest, 'peer')
            swaps.append((0x97, dest))
    else:
        swaps.append((0x2c8, 0x64a2068))
    for pos, dest in swaps:
        bad = bytearray(native)
        struct.pack_into('<i', bad, pos, dest-a-pos-4)
        require(compare(code, bad, relocs)['relocation_qualified'] and linked != bad, 'swap')
    return dict(start=a, end=a+len(code), fde=t.fdes[a], symbol=base.parallel.stable(unit[1]),
                source_offset=offset, source_body_sha256=sha(code), target_body_sha256=sha(native),
                comparison=result, relocations=relocs, bindings=links, source_frame=src, target_frame=dst,
                hits=hits, swaps=swaps, unwind=status)


def replay(t, tmp, deps):
    source = (HERE/'pairs.rs').read_text()
    image = unwind.Image(t.data)
    trace = routes(t)

    def build(name, text, a):
        flags = fold.base.BASE
        saved = flags.copy()
        if a == BRIDGE:
            flags.extend(['--cfg', 'export_pairs'])
        try:
            return lists.build(tmp/name, deps, text, 8 if a == TREE else 2)
        finally:
            flags[:] = saved

    def run(name):
        rows, bodies = [], b''
        for a, token, size in [(TREE, 'SpecFromIter', 784), (BRIDGE, 'plumbing6bridge17h', 297)]:
            objects, fs = build(name+hex(a), source, a)
            unit, = [u for u in prior.functions(objects) if token in u[1] and len(u[2]) == size]
            rows.append(measure(t, image, objects, fs, unit, a, len(bodies)))
            bodies += unit[2]
        return rows, bodies

    rows, bodies = run('first')
    require((rows, bodies) == run('repeat'), 'repeat')
    for r in rows:
        print('hits', list(map(hex,r['hits'])), 'selected', hex(r['start']))
        print('raw', r['comparison']['raw_equal_bytes'], '/', r['end']-r['start'],
              'outside', r['comparison']['equal_non_relocation_bytes'], 'fields', len(r['bindings']),
              'unwind', r['unwind'], 'mutations and swaps rejected')
        for b in r['bindings']:
            print(hex(b['offset']), b['target'], b.get('qualifies', b.get('location', b['symbol'])))
    wide = source.replace('[u64; 11]', '[u64; 12]')
    require(wide != source, 'control')
    controls = []
    for a in (TREE, BRIDGE):
        objects, fs = build('wide'+hex(a), wide, a)
        hit = any(prior.qualifies(u[2], t.body(a), u[3]) for u in prior.functions(objects))
        require(hit == (a == BRIDGE), 'stride discrimination')
        controls.append(hit)
    print('96-byte values, tree and bridge matches', controls)
    return bodies, dict(target_sha256=SHA, source_sha256=sha(source.encode()), records=rows,
                        routes=trace, wide_matches=controls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    t = Target()
    require(sha(t.data) == SHA, 'node')
    print('RE-009 #3923', SHA)
    subprocess.run(['rustc','+1.95.0','-Vv'],check=True)
    os.environ['CARGO_BUILD_JOBS'] = '4'
    with tempfile.TemporaryDirectory(dir='work') as root:
        tmp = Path(root).resolve()
        if not args.deps:
            fold.runner.dependencies(tmp/'deps')
        code, report = replay(t,tmp,(args.deps or tmp/'deps/release/deps').resolve())
    for name, raw in [('bodies.bin',code),('census.json',(json.dumps(report,indent=2,default=bytes.hex, sort_keys=True)+'\n').encode())]:
        print(name,sha(raw))
        if args.write:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, name)
