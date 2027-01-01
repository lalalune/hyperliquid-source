"""RE-005 #3929. Two QC long-sort paths in one decoder build."""
import argparse
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
QC = Path.cwd()/'research/work-items/RE-005-node115-serialization-qc-row-chain'
sys.path.insert(0, str(QC))
import qc
from qc import ROOT, MAP, VEC, WORDS, h, three, check, sha, data_ref

SMALL, PIVOT = 0x53fe830, 0x4e62f90
PATHS = [(0x4f39140, 0x4fab020, 0x64eb988, 0x4ec1a80),
         (0x4f3ab90, 0x4f57800, 0x64eb428, 0x4e78210)]
SLOTS = qc.SLOTS | {s: ('quicksort', q) for _, _, s, q in PATHS}
CMP, COPY, RESUME = 0x64dfb50, 0x64df508, 0x63f0a50


def graph():
    edges = {SMALL: [CMP]*9+[0x64dfb58, COPY, RESUME], PIVOT: [CMP, CMP]}
    for wrapper, drift, slot, quick in PATHS:
        edges[wrapper] = [0x64df498, 0x64df480, drift, 0x64df4a0, 0x64df498, 0x64df4a0, RESUME]
        edges[drift] = [slot, CMP, CMP, CMP, COPY, slot, slot, COPY, CMP, CMP, slot]
        edges[quick] = [SMALL, CMP, CMP, PIVOT, CMP, CMP, COPY, slot, CMP, COPY,
                        drift, 0x91885c, 0x649db48, 0x64df6b8, 0x649db60, 0x64df570]
    return edges


def compile_support(base, jem, units):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        for file in ('support.rs', 'node.rs', 'libbincode_fork.rlib'):
            shutil.copyfile(base/file, out/file)
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                 '-Csymbol-mangling-version=v0', '-Clto=thin']
        subprocess.run(flags+['--crate-type=rlib', '--crate-name=support', '-Ccodegen-units='+str(units),
                              'support.rs'], cwd=out, check=True)
        subprocess.run(flags+['--crate-name=node', '-Ccodegen-units=16', '-Csave-temps', '--extern',
                       'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent), '--extern',
                       'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
                       'node.rs'], cwd=out, check=True)
        return list(h.frame['collect_objs'](out))


def prior(t, objs, original):
    # Follow both entries to finish_grow, whose private ThinLTO suffix
    # changes when the support partitions change.
    todo = [(MAP, qc.entry(objs))]
    seen, starts, rows = set(), [], {}
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        if a in graph():
            starts.append((a, name))
            continue
        o, i = qc.get(objs, name)
        b = o.section(i)
        before, meta = original[a]
        check(b == before, 'decoder bytes '+hex(a))
        frame = h.frame['extract_frame'](o, i)
        check(all(meta[k] == v for k, v in frame.items() if k != 'last_in_object'), 'decoder frame')
        fields = []
        for r, old in zip(h.bundle['relocations'](o, i), meta['relocations'], strict=True):
            check(all(old[k] == v for k, v in r.items() if k != 'symbol'), 'prior RELA')
            sym = r['symbol']
            d = int(old.get('resolved', old['destination']), 16)
            if sym != old['symbol']:
                check(d == 0x5963650 and 'finish_grow' in sym and
                      sym.split('.llvm.')[0] == old['symbol'].split('.llvm.')[0], 'prior symbol '+sym)
            fields.append(dict(old, symbol=sym))
            if d in original or d in graph():
                todo.append((d, sym.removeprefix('.text.')))
            elif d == WORDS:
                obj, sec = qc.get(objs, sym.removeprefix('.text.'))
                check(len(obj.section(sec)) == 338, 'limb negative')
        row = dict(meta, **frame, symbols=[name], relocations=fields)
        if a in rows:
            prev = rows[a][1]
            check(prev == dict(row, symbols=prev['symbols']), 'shared decoder')
            prev['symbols'].append(name)
        else:
            rows[a] = b, row
    check(rows.keys() == original.keys() and sorted(a for a, _ in starts) ==
          [p[0] for p in PATHS], 'decoder graph')
    return rows, starts


def sorts(t, slots, objs, todo, edges, bindings):
    rows, seen = {}, set()
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        o, i = qc.get(objs, name)
        b = o.section(i)
        f = t.fdes[a]
        check(t.table[a] == f['fde'] and len(b) == f['range'], 'extent '+hex(a))
        z = t.body(a, len(b))
        ins = h.decode(z)
        pc = {p+x.size-4: x for p, x in ins.items()
              if 'rip' in x.op_str or x.mnemonic == 'call' and x.imm_size == 4}
        rels = list(h.bundle['relocations'](o, i))
        for r, (_, _, _, ref), d in zip(rels, o.rel[i], edges[a], strict=True):
            sym = r['symbol']
            x = pc.pop(r['offset'])
            check(r['width'] == 4 and r['addend'] == -4, 'RELA')
            r.update(destination=hex(d), instruction=x.bytes.hex())
            if r['type'] == 9:
                check(x.disp_size == 4, 'GOT operand')
                if d in (CMP, COPY):
                    check(sym == {CMP: 'memcmp', COPY: 'memcpy'}[d], 'import')
                    continue
                role, addr = bindings[d]
                check(role in sym and slots[d] == addr and addr in t.fdes, 'slot')
                r['resolved'] = hex(addr)
                if addr not in edges:
                    continue
                d = addr
            elif r['type'] == 2:
                check(x.mnemonic == 'lea', 'data operand')
                r['data'] = data_ref(t, slots, objs, o, i, ref, d, a, ins)
                continue
            else:
                check(r['type'] == 4 and x.bytes[0] == 0xe8, 'direct call')
                if d == RESUME:
                    check(sym == '_Unwind_Resume', 'resume')
                    continue
            todo.append((d, sym.removeprefix('.text.')))
        if a == PIVOT:
            check(sorted(pc) == [63, 85, 111] and all(x.mnemonic == 'call' and
                  x.operands[0].imm == 0 for x in pc.values()), 'pivot recursion')
        else:
            check(not pc, 'uncovered PC operand')
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), relocations=rels,
                   sha256=sha(b), target_sha256=sha(z), **h.frame['extract_frame'](o, i),
                   **three['check_body'](a, b, z, rels))
        if a in rows:
            prev, old = rows[a]
            check(a == SMALL and prev == b and dict(row, symbols=old['symbols']) == old, 'shared sort')
            old['symbols'].append(name)
        else:
            rows[a] = b, dict(row, symbols=[name])
    check(rows.keys() == edges.keys(), 'sort graph')
    return rows


def five(t, objs, starts, extra):
    # The wrappers and drift sections remain equal. Check the first
    # differing callee on each branch without aligning unequal extents.
    misses = []
    for a, name in starts:
        wrapper, drift, slot, quick = next(p for p in PATHS if p[0] == a)
        for addr, field in [(wrapper, 166), (drift, 401), (quick, 274), (PIVOT, None)]:
            o, i = qc.get(objs, name)
            b = o.section(i)
            rels = list(h.bundle['relocations'](o, i))
            if addr in (wrapper, drift):
                body, row = extra[addr]
                check(body == b and name in row['symbols'] and
                      all(all(r[k] == v for k, v in ref.items())
                          for r, ref in zip(row['relocations'], rels, strict=True)), 'five common')
            else:
                check(len(b) == (2070 if addr == quick else 224) != t.fdes[addr]['range'], 'five negative')
                misses.append(dict(start=hex(addr), symbol=name, size=len(b), body=b.hex(), fields=rels))
            if field:
                r, = [r for r in rels if r['offset'] == field]
                name = r['symbol'].removeprefix('.text.')
    return misses


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        base = Path(tmp)
        original, misses = qc.trace(t, slots, qc.build(base, jem))
        objects = compile_support(base, jem, 4)
        prior_rows, starts = prior(t, objects, original)
        extra = sorts(t, slots, objects, starts, graph(), SLOTS)
        check(len(extra[SMALL][1]['symbols']) == 2, 'merged small sort')
        control = compile_support(base, jem, 5)
        _, starts = prior(t, control, original)
        negative = five(t, control, sorted(starts), extra)
    blob, rows, end = bytearray(), [], 0
    for a, (b, row) in sorted((prior_rows | extra).items()):
        check(a >= end, 'overlap')
        end = a+len(b)
        rows.append(dict(row, offset=len(blob)))
        blob.extend(b)
    check(len(rows) == 25, 'union')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows), rows=rows,
                five=negative, sixteen=misses), bytes(blob)


def report(t, rec, blob):
    rows = {int(r['start'], 16): r for r in rec['rows']}
    exact = [r for a, r in rows.items() if a != VEC]
    print('frames', h.frame['verify_records'](dict(rec, windows=len(exact), rows=exact), t))
    tr = h.frame['target_record'](t, VEC)
    check(tr['program'] == h.frame['linked_program'](rows[VEC]) and
          tr['lsda'].hex() == 'ffff0111ec026d850500e6040d830500f3043c0000' and
          rows[VEC]['lsda'] == 'ffff011600ec020000ec026d850500e6040d830500f3043c0000', 'vector')
    print('LSDA mismatch', hex(VEC), rows[VEC]['lsda'], tr['lsda'].hex())
    for a in sorted(graph()):
        r = rows[a]
        b = blob[r['offset']:r['offset']+r['size']]
        three['controls'](t, r, b)
        print(hex(a), r['size'], r['raw_equal_bytes'], r['non_relocation_bytes'], len(r['relocations']))
    for x, y in zip(*PATHS):
        if x not in rows:
            continue
        check(rows[x]['sha256'] == rows[y]['sha256'] and
              rows[x]['target_sha256'] != rows[y]['target_sha256'], 'distinct placement')
        for a, other in [(x, y), (y, x)]:
            r = rows[a]
            b = blob[r['offset']:r['offset']+r['size']]
            three['require_failure'](lambda: three['check_body'](
                a, b, t.body(a, len(b)), rows[other]['relocations']))
        print('swap rejected both ways', hex(x), hex(y))
    for group in ('five', 'sixteen'):
        print(group, [(m['start'], m['size'], t.fdes[int(m['start'], 16)]['range']) for m in rec[group]])
    for label, keys in [('sort', graph()), ('union', rows)]:
        print(label, len(keys), *(sum(rows[a][k] for a in keys)
              for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')),
              'fields', sum(len(rows[a]['relocations']) for a in keys))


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
        rec, blob = capture(t, slots, jem)
        check((rec, blob) == capture(t, slots, jem), 'repeat')
        import proof
        pair, paired = proof.capture(t, slots, jem)
        check((pair, paired) == proof.capture(t, slots, jem), 'repeat pair')
    report(t, rec, blob)
    proof.report(t, pair, paired, rec)
    for name, b in [('proof.bin', paired), ('proof.json', (json.dumps(pair, indent=1, sort_keys=True)+'\n').encode()),
                    ('bodies.bin', blob), ('records.json', (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes() == b, 'drift')
        print(sha(b), name)


if __name__ == '__main__':
    main()
