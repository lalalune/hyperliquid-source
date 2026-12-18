"""The paired proof map has a separate, longer tree pivot."""
from pathlib import Path
import json
import struct
import subprocess
import tempfile

import sort
from sort import qc, ROOT, check, h, sha, three, CMP, COPY, RESUME, SMALL, PIVOT
import wide

WRAP, DRIFT, SLOT, QUICK = 0x4f3b530, 0x4f52f10, 0x64eb950, 0x4ebeca0
TREE, INNER, ALT, RECUR = 0x36f7cd0, 0x3e026b0, 0x64e9950, 0x42467b0
SHORT, MEDIAN = 0x43798c0, 0x435a190
BINDINGS = wide.SLOTS | {SLOT: ('quicksort', QUICK), ALT: ('quicksort', RECUR)}


def graph():
    edges = {PIVOT: [CMP, CMP], MEDIAN: [MEDIAN]*3+[CMP, CMP]}
    for outer, drift, slot, quick, small, pivot, literal, loc in [
            (WRAP, DRIFT, SLOT, QUICK, SMALL, PIVOT, 0x91885c, 0x649db48),
            (TREE, INNER, ALT, RECUR, SHORT, MEDIAN, 0x7c95f1, 0x64840d0)]:
        edges[outer] = [0x64df498, 0x64df480, drift, 0x64df4a0, 0x64df498, 0x64df4a0, RESUME]
        edges[drift] = [slot, CMP, CMP, CMP, COPY, slot, slot, COPY, CMP, CMP, slot]
        edges[quick] = [small, CMP, CMP, pivot, CMP, CMP, COPY, slot, CMP, COPY,
                        drift, literal, loc, 0x64df6b8, loc+24, 0x64df570]
        edges[small] = [CMP]*9+[0x64dfb58, COPY, RESUME]
    return edges


def build(base, fork, jem, units, bind=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        source = (base/'support.rs').read_text()
        split = source.index('#[inline(never)]\npub fn tree')
        (out/'support.rs').write_text(source[:split].replace('type Value = Proof;', 'type Value = Signature;'))
        (out/'trees.rs').write_text('''use support::Proof;
type Value = Proof;
type Row96 = ([u8; 20], Value);
''' + source[source.index('#[inline(never)]\npub fn push'):] + '''
#[inline(never)]
pub fn signature_tree(rows: Vec<([u8; 20], support::Signature)>)
    -> std::collections::BTreeMap<[u8; 20], support::Signature> {
    rows.into_iter().collect()
}
''')
        src = (base/'pair.rs').read_text().replace('support::push', 'trees::push')
        src = src.replace('support::tree', 'trees::tree').replace('fn main() {', '''fn main() {
    std::hint::black_box(support::push as *const ());
    std::hint::black_box(trees::signature_tree as *const ());''')
        row = (sort.HERE/'proof_row.rs').read_text()
        if bind:
            row = row.replace('Ok((addr(d)?, sig(d)?))', 'let k = addr(d)?; Ok((k, sig(d)?))')
        src = src[:src.index('#[inline(never)]\npub fn row')]+row+src[src.index('pub mod vecs'):]
        src = src.replace('fn main() {', 'fn main() {std::hint::black_box(key::<SliceReader> as *const ());')
        (out/'pair.rs').write_text(src)
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0', '-Clto=thin']

        def run(*args):
            subprocess.run(flags+list(args), cwd=out, check=True)

        run('--crate-type=rlib', '--crate-name=support', '-Ccodegen-units=3', 'support.rs')
        flags += ['--extern', 'support=libsupport.rlib']
        run('--crate-type=rlib', '--crate-name=trees', '-Ccodegen-units='+str(units), 'trees.rs')
        run('--crate-name=node', '-Ccodegen-units=16', '-Csave-temps', '--extern',
            'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent), '--extern',
            'bincode_fork='+str(fork/'libbincode_fork.rlib'), '--extern', 'trees=libtrees.rlib', 'pair.rs')
        return list(h.frame['collect_objs'](out))


def follow(t, slots, objs, old):
    root, = [s for o, i, s in objs if '6Proofs' in s and '6Decode6decode' in s]
    todo = [(wide.ROOTS[1], root)]
    rows, seen, starts, misses = {}, set(), [], []
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        if a in (WRAP, TREE):
            starts.append((a, name))
            continue
        o, i = qc.get(objs, name)
        b = o.section(i)
        fields = list(h.bundle['relocations'](o, i))
        if a == qc.WORDS:
            check(len(b) == 338 and t.fdes[a]['range'] == 479, 'limbs negative')
            misses.append(dict(start=hex(a), symbol=name, size=len(b), body=b.hex(), fields=fields))
            continue
        if a in (0x542bfd0, 0x581fec0):
            f = t.fdes[a]
            check(t.table[a] == f['fde'] and len(b) == f['range'], 'row extent')
            z = t.body(a, len(b))
            ins = h.decode(z)
            calls = {p+1: x for p, x in ins.items() if x.mnemonic == 'call'}
            want = [(25, 0x581fec0), (86, qc.WORDS), (212, qc.WORDS)] if a == 0x542bfd0 else []
            for r, (off, dst) in zip(fields, want, strict=True):
                ix = calls.pop(off)
                check((r['offset'], r['width'], r['addend'], r['type']) == (off, 4, -4, 4)
                      and ix.bytes[0] == 0xe8, 'row call')
                r.update(destination=hex(dst), instruction=ix.bytes.hex())
                todo.append((dst, r['symbol'].removeprefix('.text.')))
            check(not calls and not any('rip' in x.op_str for x in ins.values()), 'row operands')
            rows[a] = b, dict(start=hex(a), symbols=[name], size=len(b), fde=hex(f['fde']),
                              sha256=sha(b), target_sha256=sha(z), relocations=fields,
                              **h.frame['extract_frame'](o, i), **three['check_body'](a, b, z, fields))
            continue
        body, row = old[a]
        check(b == body, 'prior decoder '+hex(a))
        frame = h.frame['extract_frame'](o, i)
        check(h.frame['linked_program'](frame) == h.frame['linked_program'](row)
              and frame['lsda'] == row['lsda'], 'frame '+hex(a))
        for r, before, (_, _, _, ref) in zip(fields, row['relocations'], o.rel.get(i, []), strict=True):
            check(all(before[k] == v for k, v in r.items() if k != 'symbol'), 'prior field')
            sym = r['symbol']
            d = int(before.get('resolved', before['destination']), 16)
            r.update(before, symbol=sym)
            if d in old or d in (WRAP, TREE, wide.CALLBACKS[1]):
                todo.append((d, sym.removeprefix('.text.')))
            elif r['type'] == 2:
                if a == wide.VECTORS[1]:
                    sec = o.syms[ref][2]
                    (off, kind, add, file), = o.rel[sec]
                    raw = o.section(sec)
                    check((off, kind, add) == (0, 1, 0) and raw[:16] == struct.pack('<QQ', 0, 7)
                          and three['symbol'](objs, o, file)[3][:7] == b'pair.rs', 'proof location')
                    line, col = struct.unpack_from('<II', raw, 16)
                    check(col == 17, 'refund column')
                    r['data'] = dict(source=['pair.rs', line, col], target=before['data']['target'])
                    continue
                else:
                    data = wide.data_ref(t, slots, objs, o, i, ref, d, a, h.decode(t.body(a, len(b))))
                check(data == before['data'], 'data')
            else:
                check(sym == before['symbol'], 'external symbol')
        meta = dict(row, **frame, relocations=fields, symbols=[name])
        if a in rows:
            other = rows[a][1]
            check(other == dict(meta, symbols=other['symbols']), 'merged')
            other['symbols'].append(name)
        else:
            rows[a] = b, meta
    check(rows.keys() == old.keys() | {0x542bfd0, 0x581fec0} and len(misses) == 1 and
          sorted(a for a, _ in starts) == [TREE, WRAP], 'two entries')
    return rows, starts, misses


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        base = Path(tmp)
        old, _ = wide.trace(t, slots, wide.build(base, 1, jem), 1)
        fork = base/'qc'
        fork.mkdir()
        qc.build(fork, jem)
        objs = build(base, fork, jem, 6)
        rows, starts, misses = follow(t, slots, objs, old)
        extra = sort.sorts(t, slots, objs, starts, graph(), BINDINGS)
        control = build(base, fork, jem, 6, bind=True)
        row, = rows[0x542bfd0][1]['symbols']
        obj, idx = qc.get(control, row)
        body = obj.section(idx)
        rels = list(h.bundle['relocations'](obj, idx))
        check(len(body) == 700 and [r['offset'] for r in rels] == [25, 89, 215], 'bound key')
        misses.append(dict(start='0x542bfd0', size=len(body), symbol=row, body=body.hex(), fields=rels))
        control = build(base, fork, jem, 5)
        for a, size in [(RECUR, 2054), (MEDIAN, 203), (0x43bbdb0, 88)]:
            key = {RECUR: 'quicksort9quicksort', MEDIAN: 'median3_rec', 0x43bbdb0: 'grow_one'}[a]
            (o, i, name), = [v for v in control if key in v[2] and '5Proof' in v[2] and
                            (a == 0x43bbdb0 or 'BTreeMap' in v[2])]
            b = o.section(i)
            check(len(b) == size != t.fdes[a]['range'], 'five trees units')
            misses.append(dict(start=hex(a), symbol=name, size=len(b), body=b.hex(),
                               fields=list(h.bundle['relocations'](o, i))))
    blob, records, end = bytearray(), [], 0
    for a, (b, row) in sorted((rows | extra).items()):
        check(a >= end, 'overlap')
        end = a+len(b)
        records.append(dict(row, offset=len(blob)))
        blob.extend(b)
    check(len(records) == 28, 'proof count')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(records),
                rows=records, misses=misses), bytes(blob)


def report(t, rec, blob, other):
    rows = {int(r['start'], 16): r for r in rec['rows']}
    exact = [r for a, r in rows.items() if a != wide.VECTORS[1]]
    print('proof frames', h.frame['verify_records'](dict(rec, windows=len(exact), rows=exact), t))
    vec = wide.VECTORS[1]
    tr = h.frame['target_record'](t, vec)
    check(tr['program'] == h.frame['linked_program'](rows[vec]) and
          tr['lsda'].hex() == 'ffff0111ec026d850500e6040d830500f3043c0000' and
          rows[vec]['lsda'] == 'ffff011600ec020000ec026d850500e6040d830500f3043c0000', 'proof LSDA')
    print('LSDA mismatch', hex(vec), rows[vec]['lsda'], tr['lsda'].hex())
    for a in sorted(graph().keys() | {0x542bfd0, 0x581fec0}):
        r = rows[a]
        b = blob[r['offset']:r['offset']+r['size']]
        three['controls'](t, r, b)
        print(hex(a), r['size'], r['raw_equal_bytes'], r['non_relocation_bytes'], len(r['relocations']))
    for x, y in [(WRAP, TREE), (DRIFT, INNER), (SMALL, SHORT)]:
        check(rows[x]['sha256'] == rows[y]['sha256'], 'equal bodies')
        for a, other_va in [(x, y), (y, x)]:
            r = rows[a]
            b = blob[r['offset']:r['offset']+r['size']]
            if x == SMALL:
                check(all(dict(x, instruction=y['instruction']) == y for x, y in
                          zip(r['relocations'], rows[other_va]['relocations'], strict=True)), 'small imports')
                continue
            three['require_failure'](lambda: three['check_body'](
                a, b, t.body(a, len(b)), rows[other_va]['relocations']))
        print('same import targets' if x == SMALL else 'swap rejected both ways', hex(x), hex(y))
    print('proof misses', [(r['start'], r['size'], t.fdes[int(r['start'], 16)]['range']) for r in rec['misses']])
    combined = dict(rows)
    for r in other['rows']:
        a = int(r['start'], 16)
        prior = combined.setdefault(a, r)
        check(all(prior[k] == r[k] for k in ('sha256', 'target_sha256', 'size')) and
              [(d['offset'], d['destination']) for d in prior['relocations']] ==
              [(d['offset'], d['destination']) for d in r['relocations']], 'cross-build identity')
    end = 0
    for a in sorted(combined):
        check(a >= end, 'cross-build overlap')
        end = a+combined[a]['size']
    for label, keys in [('proof sorts', graph()), ('proof', rows), ('combined', combined)]:
        print(label, len(keys), *(sum(combined[a][k] for a in keys)
              for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')),
              'fields', sum(len(combined[a]['relocations']) for a in keys),
              'hashes', len({combined[a]['sha256'] for a in keys}))
