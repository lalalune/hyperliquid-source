"""Compare cleanup callee placements without choosing among code twins."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('l1map-resume-paths')))
from resume import walk, visitors, pc, u, RESUME
from dispatch import OUT, digest


def registered(t, va, code, body, obj, sec, off):
    shard = {0x2782480:'dep-rust-core-02', 0x5b0bda0:'harness-rematch-05'}[va]
    registry = json.loads(Path('research/byte-windows', shard+'.json').read_bytes())
    row, = [w for w in registry['windows'] if w['start'] == va]
    src = row['source']
    i = src['offset']
    assert row['end'] == va+len(code) and row['target_body_sha256'] == digest(code)
    assert Path(src['path']).read_bytes()[i:i+src['length']] == body
    assert digest(body) == src['body_sha256']
    print('registered', row['id'], code.hex(), body.hex())
    for x, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        if not off <= x < off+len(body):
            continue
        pos = x-off
        assert add == -4
        ptr = pc(code, va, pos)
        if kind == 4:
            assert code[pos-1] == 0xe8
        else:
            assert kind == 9 and code[pos-2:pos] == b'\xff\x15'
        dest = ptr if kind == 4 else int(t.slots[ptr], 16)
        name = obj.symbol(sym)
        if name == '_Unwind_Resume':
            assert dest == 0x63f0a50
        if 'panic_in_cleanup' in name:
            assert dest == 0x1680cab
        if name == '_rjem_sdallocx':
            assert dest == 0x635de30
        print('operand', pos, name, hex(ptr), hex(dest))




def collect(t):
    edges = defaultdict(set)
    for a, f, code, ins, candidates in visitors(t):
        for s, n, p, action in f['sites'] or []:
            if action or not p:
                continue
            calls, _ = walk(a, code, ins, candidates, p)
            for x, rel in calls.items():
                if RESUME in rel:
                    continue
                raw = ins[x].bytes
                if raw[:2] == b'\xff\x15':
                    assert rel == {(9, '_rjem_sdallocx', -4)}
                    slot = pc(code, a, x+2)
                    assert t.slots[slot] == '0x635de30'
                    dest = 0x635de30
                else:
                    assert raw[0] == 0xe8
                    assert all(k == 4 and add == -4 and 'drop_in_place' in sym for k, sym, add in rel)
                    dest = pc(code, a, x+1)
                edges[dest].add((a, a+x, raw.hex(), tuple(sorted(r[1] for r in rel))))
    return edges


def main():
    if not __debug__:
        raise RuntimeError('enable assertions')
    t = u.load_target()
    edges = collect(t)
    needed = {name for rows in edges.values() for *_, names in rows for name in names}
    index = defaultdict(list)
    for path in sorted(OUT.glob('*.alt_state_decode*-*.rcgu.o.rcgu.o')):
        obj = u.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            for name in needed.intersection(names):
                index[name].append((obj, sec, off, size, path.name))
    prior = {int(line.split()[0], 16) for name in
             ('RE-002-node115-unwind-comparison', 'RE-002-i11364-build-variants')
             for line in (HERE.parents[1]/name/'results.tsv').read_text().splitlines()[1:]}
    print(u.SHA256)
    counts = Counter()
    for va, rows in sorted(edges.items()):
        symbols = sorted({s for *_, names in rows for s in names})
        print('destination', hex(va), 'prior', int(va in prior), *symbols)
        for caller, site, raw, names in sorted(rows):
            print('call', hex(caller), hex(site), raw, *(symbols.index(s) for s in names))
        if va == 0x635de30:
            counts['allocator_calls'] += len(rows)
            continue
        f = t.frame(va)
        code = t.body(va, f['range'])
        native = [t._record_bytes(f[k]) for k in ('cie_va','fde')]
        table = b''
        if f['lsda'] is not None:
            at = t._offset('.gcc_except_table', f['lsda_va'])
            table = t.data[at:at+len(f['lsda'])]
            assert f['lsda'] == table
        print('target', len(code), digest(code), *(hex(f[k] or 0) for k in ('cie_va','fde','lsda_va')),
              *(r.hex() or '-' for r in native+[table]))
        matches = set()
        literal = False
        for num, sym in enumerate(symbols):
            assert index[sym]
            for obj, sec, off, size, path in index[sym]:
                body, fields = obj.body(sec, off, size)
                h = obj.frame(sec, off)
                result = u.cause(h, f)
                ok = u.same_code(body, fields, code)
                i, pos, end, (cie, _), _ = obj._sites[sec, off]
                lsda = b''
                if h['lsda'] is not None:
                    j, at = obj.place(obj.relocations(i)[pos+17])
                    lsda = obj.section(j)[at:at+len(h['lsda'])]
                    assert lsda == h['lsda']
                rel = [(x-off,k,add) for x,(k,_,add) in sorted(obj.relocations(sec).items())
                       if off <= x < off+size]
                print('object', num, path, sec, off, size, digest(body), int(ok), result,
                      cie.hex(), obj.section(i)[pos:end].hex(), lsda.hex() or '-',
                      json.dumps(rel,separators=(',',':'), sort_keys=True))
                if not ok:
                    counts['rejected_candidates'] += 1
                    continue
                assert result == 'equal' and h['range'] == size == f['range']
                assert not h['types'] and not f['types'] and lsda == table
                assert all(k in (2,4,9) and 0 < x <= size-4 for x,k,_ in rel)
                assert fields == tuple((x,4) for x,_,_ in rel)
                assert not u.same_code(body, fields, bytes([code[0]^1])+code[1:])
                assert not u.same_code(body, fields, code[:-1])
                assert 'cfa' in u.differences(dict(h,cfa=h['cfa'][:-1]),f)
                if lsda:
                    bad = lsda[:-1]+bytes([lsda[-1]^1])
                    assert 'lsda' in u.differences(dict(h,lsda=bad),f)
                literal |= code == body
                matches.add(sym)
                if va not in prior:
                    registered(t, va, code, body, obj, sec, off)
                counts['accepted_candidates'] += 1
        counts['direct_calls'] += len(rows)
        if not matches:
            counts['unbound'] += 1
            continue
        counts['raw' if literal else 'normalized'] += 1
        counts['matched_bytes'] += len(code)
        counts['multiple_symbols'] += len(matches)>1
        counts['outside_prior'] += va not in prior
        counts['lsda'] += bool(table)
        counts['lsda_bytes'] += len(table)
        counts['fde_bytes'] += len(native[1])
        counts['compatible_calls'] += sum(bool(matches.intersection(r[-1])) for r in rows)
    print(json.dumps(counts, sort_keys=True))


if __name__ == '__main__':
    main()
