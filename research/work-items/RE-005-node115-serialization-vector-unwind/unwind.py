"""RE-005 #3929. Factor the two upper vectors' exception-table differences."""
import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = Path.cwd()/'research/work-items/RE-005-node115-serialization-qc-sort-chain'
sys.path.insert(0, str(BASE))
from sort import ROOT, h, qc, sha, check, three, compile_support
import proof
import wide

HELPERS = ('invalid_varint_discriminant', 'varint_decode_u64_slow')
SCALAR, SLOW, INVALID = 0x5821250, 0x58225c0, 0x5822700
MATCH = 'ffff0111ec026d850500e6040d830500f3043c0000'
MISS = 'ffff011600ec020000ec026d850500e6040d830500f3043c0000'


def prepare(base, pair, jem):
    qc.build(base, jem)
    wide.sources(pair, 1)
    caller = base/'node.rs'
    src = caller.read_text()
    start, end = src.index('pub mod vecs'), src.index('\n}\nuse vecs::*;')
    body = src[src.index('    #[inline(never)]', start):end]
    src = src[:start]+src[end+len('\n}\nuse vecs::*;'):]
    caller.write_text(src.replace('read_vec::<SliceReader>', 'read_vec::<SliceReader, Row>'))
    other = pair/'pair.rs'
    src = other.read_text()
    src = src[:src.index('pub mod vecs')]+'''pub mod vecs {
    pub use bincode_fork::read_vec;
}
'''+src[src.index('fn limbs<'):]
    other.write_text(src.replace('fn main() {', 'fn main() {std::hint::black_box(bincode_fork::slow_paths());'))
    return (base/'fork/de.rs').read_text()+'\n'+body.replace('read_vec<R: Reader>', 'read_vec<R: Reader, Row>')+'\n'


def fork(base, src, lib, mask):
    env = os.environ.copy()
    env.pop('RUSTC_BOOTSTRAP', None)
    if mask:
        env['RUSTC_BOOTSTRAP'] = 'bincode_fork'
        lib = '#![feature(rustc_attrs)]\n'+lib
    for bit, helper in enumerate(HELPERS):
        token = 'pub fn '+helper+'<'
        check(src.count(token) == 1, 'helper')
        if mask & (1 << bit):
            src = src.replace(token, '#[rustc_nounwind] '+token)
    (base/'fork/de.rs').write_text(src)
    (base/'fork/lib.rs').write_text(lib)
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Csymbol-mangling-version=v0', '-Clto=thin', '--crate-type=rlib',
                    '--crate-name=bincode_fork', 'fork/lib.rs'], env=env, cwd=base, check=True)


def trace(t, slots, objs, paired, mask):
    src = 'proof.json' if paired else 'records.json'
    rec = json.loads((BASE/src).read_text())
    check(rec['target']['sha256'] == h.SHA, 'reference digest')
    rows = {int(r['start'], 16): r for r in rec['rows']}
    root, vec, tag = (0x4de6040, 0x5826110, '6Proofs') if paired else (0x4de6470, 0x5825e60, '5Votes')
    name, = [s for o, i, s in objs if tag in s and '6Decode6decode' in s]
    todo, seen, frames, focus = [(root, name)], set(), {}, {}
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        row = rows[a]
        check(t.table.get(a) == t.fdes[a]['fde'], 'frame header')
        o, i = qc.get(objs, name)
        b = o.section(i)
        check(len(b) == t.fdes[a]['range'] and sha(b) == row['sha256'], 'compiler '+hex(a))
        z = t.body(a, len(b))
        check(sha(z) == row['target_sha256'], 'node body')
        rels = list(h.bundle['relocations'](o, i))
        for r, old, (_, _, _, ref) in zip(rels, row['relocations'], o.rel.get(i, []), strict=True):
            check(all(old[k] == v for k, v in r.items() if k != 'symbol'), 'field')
            sym = r['symbol']
            dst = int(old['destination'], 16)
            r['destination'] = hex(dst)
            if 'resolved' in old:
                check(slots[dst] == int(old['resolved'], 16), 'slot')
                dst = slots[dst]
            if dst in rows:
                todo.append((dst, sym.removeprefix('.text.')))
            elif a == vec and r['type'] == 2:
                sec = o.syms[ref][2]
                (pos, kind, add, path), = o.rel[sec]
                n, line, column = struct.unpack_from('<QII', o.section(sec), 8)
                filename = three['symbol'](objs, o, path)[3][:n]
                check((pos, kind, add, filename, column) == (0, 1, 0, b'fork/de.rs', 17), 'refund')
                r['location'] = [filename.decode(), line, column]
            elif r['type'] != 2:
                if dst == 0x5821540:
                    stem, suffix = sym.rsplit('.llvm.', 1)
                    check(suffix.isdecimal() and stem == old['symbol'].rsplit('.llvm.', 1)[0], 'limbs')
                else:
                    check(sym == old['symbol'], 'external')
        three['check_body'](a, b, z, rels)
        frame = h.frame['extract_frame'](o, i)
        if a in frames:
            check(h.frame['linked_program'](frames[a]) == h.frame['linked_program'](frame)
                  and frames[a]['lsda'] == frame['lsda'], 'merged frame')
        current = dict(row, **frame, relocations=rels)
        frames[a] = current
        if a in (root, vec, SCALAR, SLOW, INVALID):
            focus.setdefault(hex(a), []).append(dict(name=name, fields=rels, **frame))
    check(frames.keys() == rows.keys(), 'closure')
    target = h.frame['target_record'](t, vec)
    check(target['lsda'].hex() == MATCH and target['program'] == h.frame['linked_program'](frames[vec]), 'vector CFA')
    check(frames[vec]['lsda'] == (MATCH if mask == 3 else MISS), 'joint condition')
    if mask != 3:
        three['require_failure'](lambda: h.frame['verify_records'](
            dict(rec, windows=1, rows=[frames[vec]]), t))
        frames.pop(vec)
    else:
        for key in ('lsda', 'program'):
            corrupt = bytearray.fromhex(frames[vec][key])
            corrupt[-1] ^= 1
            bad = dict(frames[vec], **{key: corrupt.hex()})
            three['require_failure'](lambda: h.frame['verify_records'](dict(rec, windows=1, rows=[bad]), t))
    stats = h.frame['verify_records'](dict(rec, windows=len(frames), rows=list(frames.values())), t)
    return dict(start=hex(root), vector=hex(vec), mask=mask, compared=len(rows), frames=stats,
                reference=src, digest=sha((BASE/src).read_bytes()), focus=focus)


def local_helpers(t, base, src, lib, jem):
    # Force specialization at the caller by retaining the function pointers there.
    pos = lib.rindex('#[inline(never)]')
    caller = base/'node.rs'
    caller.write_text(caller.read_text().replace('bincode_fork::slow_paths()', 'slow_paths()')
                      +'\n'+lib[pos:])
    fork(base, src, lib[:pos], 0)
    objs = compile_support(base, jem, 4)
    name = qc.entry(objs)
    rec = json.loads((BASE/'records.json').read_text())
    rows = {int(r['start'], 16): r for r in rec['rows']}
    out = []
    for a, index in [(qc.MAP, 1), (qc.VEC, 0), (SCALAR, 1), (SLOW, 1), (INVALID, None)]:
        o, i = qc.get(objs, name)
        b = o.section(i)
        rels = list(h.bundle['relocations'](o, i))
        row = rows[a]
        if a in (SCALAR, SLOW):
            check(len(b) == (226 if a == SCALAR else 313), 'local reader size')
            for r, old in zip(rels[1:], row['relocations'][1:], strict=True):
                p = r['offset']
                check(b[p-1] == 0xe8 and old['instruction'].startswith('ff15'), 'call form')
        else:
            check(sha(b) == row['sha256'], 'unchanged reader')
            frame = h.frame['extract_frame'](o, i)
            h.frame['verify_records'](dict(rec, windows=1, rows=[dict(row, **frame)]), t)
        out.append(dict(start=hex(a), size=len(b), sha256=sha(b), fields=rels))
        if index is not None:
            name = rels[index]['symbol'].removeprefix('.text.')
    return out


def capture(t, slots, jem):
    records = []
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        base = Path(tmp)
        pair = base/'paired'
        pair.mkdir()
        src = prepare(base, pair, jem)
        lib = (base/'fork/lib.rs').read_text()
        for mask in range(4):
            fork(base, src, lib, mask)
            records.append(trace(t, slots, compile_support(base, jem, 4), False, mask))
            records.append(trace(t, slots, proof.build(pair, base, jem, 6), True, mask))
        local = local_helpers(t, base, src, lib, jem)
    return dict(local=local, target=dict(path=h.TARGET, sha256=h.SHA), helpers=HELPERS, runs=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        jem = qc.allocator(Path(tmp))
        rec = capture(t, slots, jem)
        check(rec == capture(t, slots, jem), 'repeat')
    print('bits low to high', *HELPERS)
    for run in rec['runs']:
        f = run['frames']
        v, = run['focus'][run['vector']]
        loc, = [r['location'] for r in v['fields'] if 'location' in r]
        print(run['start'], run['vector'], run['mask'], run['compared'], f['total'],
              f['cfa_bytes'], f['lsda_bytes'], v['lsda'], *loc)
    for row in rec['local']:
        print('local', row['start'], row['size'], [f['offset'] for f in row['fields']])
    print('rejected both vector CFA and LSDA mutations')
    b = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(b)
    check(path.read_bytes() == b, 'record drift')
    print(sha(b), path.name)


if __name__ == '__main__':
    main()
