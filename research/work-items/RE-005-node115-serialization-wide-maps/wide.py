"""RE-005 #3929. Three independent map builds with 96-byte rows."""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WI = Path.cwd()/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
CHAIN = WI/(PREFIX+'peer-chain')
sys.path.insert(0, str(CHAIN))
from chain import h, ROOT, allocator, check, three, sha, plan, data_ref, va, BINDINGS, IMPORTS

ROOTS = (0x2dd25f0, 0x4de6040, 0x4de6470)
VECTORS = (0x232be90, 0x5826110, 0x5825e60)
TREES = (0x23b6cc0, 0x51599d0, 0x515d480)


def sources(out, j):
    pair = WI/(PREFIX+'paired-maps')
    greeting = WI/(PREFIX+'greeting-maps')
    qc = WI/(PREFIX+'qc-inline-votes')
    app = ['maps.rs', 'pair.rs', 'node.rs'][j]
    if j == 2:
        unit = (qc/'qc.rs').read_text(encoding="utf-8").split('fn main()')[0]
        unit = unit.replace('impl Decode for Votes {', 'impl Decode for Votes {\n        #[inline(never)]')
        unit += (WI/(PREFIX+'qc-outlined-votes')/'host.rs').read_text(encoding="utf-8")
    else:
        unit = (pair/'pair.rs').read_text(encoding="utf-8")
    unit = unit.replace('jem_shim::JemShim', 'tikv_jemallocator::Jemalloc')
    unit = unit.replace('let n = usize::decode(d)?;', 'let n = u64::decode(d)? as usize;')
    a = unit.index('        if d.config.limit().is_some()', unit.index('let stride'))
    b = unit.index('        let mut rows', a)
    unit = unit[:a]+(HERE/'claim.rs').read_text(encoding="utf-8")+unit[b:]
    if j == 0:
        (out/'pair.rs').write_text(unit, encoding="utf-8")
        shutil.copyfile(pair/'support.rs', out/'signatures.rs')
        unit = (greeting/app).read_text(encoding="utf-8").replace('jem_shim::JemShim', 'tikv_jemallocator::Jemalloc')
        unit = unit.replace('let n = usize::decode(d)?;', 'let n = u64::decode(d)? as usize;')
    support = ([greeting, pair, qc][j]/'support.rs').read_text(encoding="utf-8")
    value = 'Vote' if j == 2 else 'Proof'
    support += f'\ntype Value = {value};\ntype Row96 = ([u8; 20], Value);\n'
    support += (HERE/'consumer.rs').read_text(encoding="utf-8")
    roots = ['support::push', 'support::tree']
    if j != 2:
        roots.append(('pair::' if j == 0 else '')+'vecs::read_vec::<SliceReader,([u8;20],support::Proof)>')
    for name in roots:
        unit = unit.replace('fn main() {', 'fn main() {std::hint::black_box('+name+' as *const ());')
    (out/'support.rs').write_text(support, encoding="utf-8")
    (out/app).write_text(unit, encoding="utf-8")
    return app


def build(out, j, jem, probe=False):
    app = sources(out, j)
    src = WI/(PREFIX+'addr20-u64-decode')/'harness/bincode-fork/src'
    shutil.copytree(src, out/'fork')
    lib = out/'fork/lib.rs'
    lib.write_text(lib.read_text(encoding="utf-8")+(CHAIN/'roots.rs').read_text(encoding="utf-8"), encoding="utf-8")
    env = os.environ.copy()
    if probe:
        # Deliberately test a local codegen hypothesis. Never use it as a
        # contract for arbitrary Rust Reader implementations.
        env['RUSTC_BOOTSTRAP'] = 'bincode_fork'
        lib.write_text('#![feature(rustc_attrs)]\n'+lib.read_text(encoding="utf-8"), encoding="utf-8")
        de = out/'fork/de.rs'
        de.write_text(de.read_text(encoding="utf-8").replace('impl Decode for u64 {',
                                            'impl Decode for u64 { #[rustc_nounwind]'), encoding="utf-8")
    path = out/app
    path.write_text(path.read_text(encoding="utf-8").replace('fn main() {',
                    'fn main() {std::hint::black_box(bincode_fork::slow_paths());'), encoding="utf-8")
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Clto=thin']

    def run(*args):
        subprocess.run(flags+list(args), cwd=out, check=True, env=env)

    run('--crate-type=rlib', '--crate-name=bincode_fork', 'fork/lib.rs')
    run('--crate-type=rlib', '--crate-name=support', '-Ccodegen-units=16', 'support.rs')
    run('--crate-name=node', '-Ccodegen-units=16', '-Csave-temps', '--extern',
        'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent), '--extern',
        'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib', app)
    return list(h.frame['collect_objs'](out))



SLOTS = BINDINGS | {
    0x64e8668: ('driftsort_main', 0x4f3b530), 0x64e58d0: ('driftsort_main', 0x36f7cd0),
    0x64e88d8: ('driftsort_main', 0x4f39140), 0x64e51b0: ('driftsort_main', 0x4f3ab90),
    0x64e4fd8: ('grow_one', 0x43bbdb0), 0x64e5010: ('grow_one', 0x5962150),
}
EXTERNAL = IMPORTS | {0x64dfb50: 'memcmp'}
CALLBACKS = (0x2455370, 0x542bfd0, 0x5820e50)


def graph(j):
    upper, vote = int(j > 0), j == 2
    root, vec, tree = ROOTS[j], VECTORS[j], TREES[j]
    dedup, shrink, insertion, guard, collect, bulk, reserve, finish, scalar, loc = [
        (0x2318520, 0x24d0960, 0x26c75f0, 0x2488950, 0x22c8f60, 0x1ce3230,
         0x231e050, 0x231dc90, 0x2cd7ac0, 0x642e2a0),
        (0x5b2d7c0, 0x5801ca0, 0x53e6aa0, 0x57be380, 0x5ad68f0, 0x4cc7770,
         0x5963a10, 0x5963650, 0x5821250, 0x64b0ff0)][upper]
    sort, inner, growth, grow, realloc = (
        (0x64e88d8, 0x64e51b0, 0x64e5010, 0x5962150, 0x5963650) if vote else
        (0x64e8668, 0x64e58d0, 0x64e4fd8, 0x43bbdb0, 0x43bd550))
    text, point, second, msg, place, unwrap = [
        (0x5cd6a8, 0x641fa70, 0x641fae8, 0x5cd888, 0x641fbd8, 0x641fb00),
        (0x913338, 0x649a468, 0x649a4e0, 0x913518, 0x649a5d0, 0x649a4f8)][upper]
    old = plan()
    edges = {a: old[a] for a in (scalar, 0x58225c0, 0x5822700, reserve, finish)}
    malloc, free, copy, move, err, resume = 0x64df480, 0x64df4a0, 0x64df508, 0x64df568, 0x64df498, 0x63f0a50
    alloc_err, panic = 0x64df490, 0x64df730
    edges.update({
        root: [CALLBACKS[j], vec, dedup, tree, shrink, insertion, sort, free, resume],
        vec: [scalar, malloc, growth, free, loc, 0x64df848, err, free, resume],
        dedup: [], insertion: [0x64dfb50], guard: [move, copy],
        tree: [collect, malloc, bulk, free, insertion, alloc_err, inner, free, resume],
        shrink: [copy, copy, move, 0x64df588, err, free, guard, resume],
        collect: [free, move, reserve, copy, resume, free, free, resume],
        bulk: [copy, malloc, malloc, malloc, free, move, move, copy, move, copy, alloc_err,
               text, point, panic, alloc_err, 0x4585c0, second, panic, msg, place, panic,
               alloc_err, unwrap, 0x64df830, free, free, resume],
        grow: [realloc, err], realloc: old[finish],
    })
    return edges


def location(t, slots, objs, o, ref, dst, j):
    expected = ('node.rs', 57, 17) if j == 2 else ('pair.rs', 46, 17)
    sec = o.syms[ref][2]
    (pos, kind, add, sym), = o.rel[sec]
    check((pos, kind, add) == (0, 1, 0) and o.section(sec) == struct.pack('<QQII', 0, 7, *expected[1:])
          and three['symbol'](objs, o, sym)[3][:7] == expected[0].encode(), 'source Location')
    path = b'z_forks/bincode-fork/src/de/decoder.rs'
    check(slots[dst] == 0x434850 and va(t, slots[dst], len(path)) == path and
          va(t, dst+8, 16) == struct.pack('<QII', len(path), 93, 13), 'target Location')
    return dict(source=expected, target=(path.decode(), 93, 13))


def trace(t, slots, objs, j):
    edges = graph(j)
    root = ROOTS[j]
    tag = '5Votes' if j == 2 else '6Proofs'
    name, = [s for o, i, s in objs if tag in s and '6Decode6decode' in s and len(o.section(i)) == 453]
    todo, rows, seen, misses = [(root, name)], {}, set(), []
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        (o, idx, _), = [v for v in objs if v[2] == name]
        b = o.section(idx)
        f = t.fdes[a]
        check(t.table[a] == f['fde'], 'FDE index')
        z = t.body(a, f['range'])
        rels = list(h.bundle['relocations'](o, idx))
        if a not in edges:
            check('driftsort_main' in name or a == CALLBACKS[j] and '3row' in name, 'frontier')
            check(len(b) != len(z) or not h.compare(b, z, rels)['relocation_qualified'], 'negative control')
            misses.append((a, name, b, rels))
            continue
        check(len(b) == len(z), 'extent '+hex(a))
        ins = h.decode(z)
        pc = {p+i.size-4: i for p, i in ins.items() if 'rip' in i.op_str
              or i.mnemonic == 'call' and i.imm_size == 4}
        for r, (_, _, _, ref), dst in zip(rels, o.rel.get(idx, []), edges[a], strict=True):
            i = pc.pop(r['offset'])
            check(r['width'] == 4 and r['addend'] == -4, 'RELA')
            r.update(destination=hex(dst), instruction=i.bytes.hex())
            sym = r['symbol']
            if r['type'] == 9:
                check(i.disp_size == 4, 'GOTPCREL')
                if dst in EXTERNAL:
                    check(EXTERNAL[dst] == sym, 'import')
                    continue
                role, addr = SLOTS[dst]
                check(role in sym and slots[dst] == addr and addr in t.fdes, 'slot '+hex(dst))
                r['resolved'] = hex(addr)
                if addr not in edges and role != 'driftsort_main':
                    continue
                dst = addr
            elif r['type'] == 2:
                check(i.mnemonic == 'lea' and i.disp_size == 4, 'PC32')
                if dst != CALLBACKS[j]:
                    if a in VECTORS:
                        r['data'] = location(t, slots, objs, o, ref, dst, j)
                    else:
                        r['data'] = data_ref(t, slots, objs, o, idx, ref, dst, a, ins)
                    continue
            else:
                check(r['type'] == 4 and i.bytes[0] == 0xe8, 'direct')
                if dst == 0x63f0a50:
                    check(sym == '_Unwind_Resume', 'resume')
                    continue
                check(dst in edges, 'call target')
            todo.append((dst, sym.removeprefix('.text.')))
        check(not pc, 'uncovered PC operands')
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), relocations=rels,
                   sha256=sha(b), target_sha256=sha(z), **h.frame['extract_frame'](o, idx),
                   **three['check_body'](a, b, z, rels))
        if a in rows:
            prior, old = rows[a]
            check(b == prior and dict(row, symbols=old['symbols']) == old, 'shared address '+hex(a))
            old['symbols'].append(name)
        else:
            rows[a] = b, dict(row, symbols=[name])
    check(set(rows) == set(edges) and len(misses) == 3, 'traversal')
    return rows, misses


def objects(j, jem, probe=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        return build(Path(tmp), j, jem, probe)


def variant(t, j, group, objs):
    a = VECTORS[j]
    body, row = group[a]
    o, i, _ = next(v for v in objs if v[2] in row['symbols'])
    rel = list(h.bundle['relocations'](o, i))
    for new, old in zip(rel, row['relocations'], strict=True):
        check(all(new[k] == old[k] for k in new if k != 'symbol' or new['type'] != 2), 'vector field')
    frame = h.frame['extract_frame'](o, i)
    check(body == o.section(i) and row['lsda'] == 'ffff011600ec020000ec026d850500e6040d830500f3043c0000'
          and frame['lsda'] == 'ffff0111ec026d850500e6040d830500f3043c0000'
          and dict(row, **frame) == dict(row, lsda=frame['lsda']), 'LSDA variant')
    target = dict(sha256=h.SHA)
    three['require_failure'](lambda: h.frame['verify_records'](dict(target=target, windows=1, rows=[row]), t))
    altered = dict(row, **frame)
    h.frame['verify_records'](dict(target=target, windows=1, rows=[altered]), t)
    name = rel[0]['symbol'].removeprefix('.text.')
    o, i, _ = next(v for v in objs if v[2] == name)
    bad = o.section(i)
    calls = list(h.bundle['relocations'](o, i))
    check(len(bad) == 220 and t.fdes[0x5821250]['range'] == 229 and
          'panic_cannot_unwind' in calls[-1]['symbol'], 'scalar mismatch')
    return dict(vector_frame=frame, vector_fields=rel, scalar=name, scalar_body=bad.hex(),
                scalar_fields=calls, scalar_frame=h.frame['extract_frame'](o, i))


def capture(t, slots, jem):
    builds, bodies = {}, {}
    for j, root in enumerate(ROOTS):
        group, misses = trace(t, slots, objects(j, jem), j)
        for a, (b, row) in group.items():
            check(bodies.setdefault(a, b) == b, 'inconsistent shared body')
        rec = dict(rows=[r for b, r in group.values()], misses=[
            dict(start=hex(a), target_size=t.fdes[a]['range'], symbol=name, body=b.hex(), fields=rels)
            for a, name, b, rels in misses])
        if j:
            rec['probe'] = variant(t, j, group, objects(j, jem, True))
        builds[hex(root)] = rec
    blob, offsets, end = bytearray(), {}, 0
    for a, b in sorted(bodies.items()):
        check(a >= end, 'overlap')
        end = a+len(b)
        offsets[hex(a)] = len(blob)
        blob.extend(b)
    check(len(bodies) == 32, 'union')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), offsets=offsets, builds=builds), bytes(blob)


def report(t, rec, blob):
    rows = {}
    for root, build_rec in rec['builds'].items():
        print('root', root, 'observations', len(build_rec['rows']))
        for bad in build_rec['misses']:
            print('rejected', bad['start'], len(bytes.fromhex(bad['body'])), 'target', bad['target_size'])
        for row in build_rec['rows']:
            a = int(row['start'], 16)
            accepted = row
            if a in VECTORS[1:]:
                accepted = dict(row, **build_rec['probe']['vector_frame'])
                print('LSDA mismatch', hex(a), row['lsda'], 'probe', accepted['lsda'], 'scalar 220/229')
            h.frame['verify_records'](dict(target=rec['target'], windows=1, rows=[accepted]), t)
            rows.setdefault(a, accepted)
    for a in sorted(rows):
        row = rows[a]
        p, n = rec['offsets'][hex(a)], row['size']
        three['controls'](t, row, blob[p:p+n])
        print(hex(a), n, row['raw_equal_bytes'], row['non_relocation_bytes'], len(row['relocations']))
    for a, other in [(ROOTS[0], ROOTS[1]), (ROOTS[1], ROOTS[2]), (TREES[0], TREES[1]),
                     (TREES[1], TREES[2]), (VECTORS[0], VECTORS[1]), (VECTORS[1], VECTORS[2]),
                     (0x1ce3230, 0x4cc7770)]:
        row, alt = rows[a], rows[other]
        check(row['sha256'] == alt['sha256'], 'twin source')
        n, p = row['size'], rec['offsets'][hex(a)]
        three['require_failure'](lambda: three['check_body'](
            a, blob[p:p+n], t.body(a, n), alt['relocations']))
    for label, entries in [('default', [v for a, v in rows.items() if a not in VECTORS[1:]]),
                           ('probe only', [rows[a] for a in VECTORS[1:]])]:
        print(label, h.frame['verify_records'](dict(target=rec['target'], windows=len(entries), rows=entries), t))
    print('total', *(sum(r[k] for r in rows.values()) for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')))
    print('fields', sum(len(r['relocations']) for r in rows.values()))
    print('raw bodies', sum(r['raw_equal'] for r in rows.values()))
    print('source hashes', len(set(r['sha256'] for r in rows.values())))
    print('rejected byte changes, truncations, frame changes, jump table mutations and seven edge swaps')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    dyn = list(struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')))
    slots = {a: d for a, k, d in dyn if k == 8}
    strings = h.bundle['section'](t, '.dynstr')
    syms = h.bundle['section'](t, '.dynsym')
    for addr, symbol in EXTERNAL.items():
        idx, = [k >> 32 for a, k, _ in dyn if a == addr and k & 0xffffffff == 6]
        off, = struct.unpack_from('<I', syms, idx*24)
        check(strings[off:].split(bytes(1), 1)[0] == symbol.encode(), 'import')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        jem = allocator(Path(tmp))
        rec, blob = capture(t, slots, jem)
        check((rec, blob) == capture(t, slots, jem), 'repeat')
    report(t, rec, blob)
    for filename, raw in [('bodies.bin', blob), ('records.json', (json.dumps(rec, indent=1)+'\n').encode())]:
        if args.write:
            (HERE/filename).write_bytes(raw)
        check(raw == (HERE/filename).read_bytes(), 'drift '+filename)
        print(sha(raw), filename)


if __name__ == '__main__':
    main()
