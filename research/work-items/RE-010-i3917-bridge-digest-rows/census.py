"""RE-010 #3917. Digest-keyed withdrawal promotion and the append cleanup graph."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT/'research/work-items/RE-010-i3917-bridge-append-cleanup'
sys.path.insert(0, str(BASE))
import append as a
import compare as c
from compare import SHA, edge, fails, hash_bytes, need, rows

WINDOW_PREFIX = 'node115-bridge-digest-rows-'
OUTER, BULK, DROP = 0x3dd51f0, a.BULK, 0x36e1920
DIRECT = {919: a.DIGEST_NEXT, 1063: a.EMPTY_NEXT, 2211: a.VECTOR, 3397: DROP,
          3421: a.VOTES, 3442: a.VOTES, 3455: a.DEDUP}
GRAPH = {BULK: DIRECT, DROP: {119: a.EMPTY_NEXT}, **a.GRAPH}
GOT = {**a.SLOTS, 'malloc': (0x64df480, 0x6355830),
       '5panic': (0x64df730, 0x1680e60), '18handle_alloc_error': (0x64df490, 0x141e251),
       'memmove': (0x64df568, None), 'memcpy': (0x64df508, None)}
DATA = {3201: 0x797cfc, 3208: 0x6465038, 3244: 0x797ed4, 3251: 0x64651a0,
        3287: 0x4585c0, 3294: 0x64650b0, 3332: 0x64650c8}
LIMIT = '-Cllvm-args=-import-instr-limit=125'


def source():
    text = (a.BASE/'probe.rs').read_text(encoding="utf-8")
    need(text.count('type K = Payload;') == text.count('Record<Payload, Digest') == 1, 'probe')
    return (text.replace('../../../src/', str(ROOT/'src')+'/')
            .replace('type K = Payload;', 'type K = Digest;')
            .replace('Record<Payload, Digest', 'Record<Digest, Digest'))


def inner(path, units, payload=False):
    path.mkdir(parents=True)
    text = source().split('fn main()')[0] + (BASE/'entries.rs').read_text(encoding="utf-8")
    if payload:
        text = text.replace('type K = Digest;', 'type K = Payload;', 1)
    (path/'p.rs').write_text(text, encoding="utf-8")
    subprocess.run(['rustc', '+1.95.0', *rows.FLAGS, LIMIT, '--cfg', 'cleanup',
                    f'-Ccodegen-units={units}', '--out-dir', path, path/'p.rs'], check=True)
    objects = [rows.insert.Object(p) for p in sorted(path.glob('*.o'))]
    symbols = {}
    for i, obj in enumerate(objects):
        obj.others = objects
        for name, kind, sec, start, size in obj.symbols:
            if kind == 2 and sec and size:
                symbols[i, name] = obj, sec, start, size
    return symbols, a.unique(symbols, '9bulk_push', '5Votes', '15DedupSortedIter')


def outer(t, path):
    path.mkdir(parents=True)
    (path/'probe.rs').write_text(source(), encoding="utf-8")
    previous = c.HERE
    try:
        c.HERE = path
        built = c.build(path/'out', 'outer', 5)
    finally:
        c.HERE = previous
    name, = [s for s in built if re.search(rows.PATTERNS['ring'], s)]
    fields = c.extract(built, name)
    code, links, exc, frames = fields
    row = c.check(t, OUTER, *fields)
    fails(c.check, t, OUTER, code[:-1], links, exc, frames)
    fails(c.check, t, OUTER, code, links[:-1], exc, frames)
    for off in (1055, 1066, 1160):
        edge(t, OUTER, off, 0x4531b70)
    old = json.loads((a.BASE/'records.json').read_bytes())['records'][0]
    need(old['target']['start'] == OUTER and old['source_sha256'] == hash_bytes(code),
         'payload and digest outer collectors differ')
    row.update(symbol=name, length=len(code), offset=0)
    return row, code


def validate(t, va, code, links, table):
    if va in a.GRAPH:
        return a.validate(t, va, code, links, table)
    mask = {r['offset']+i for r in links for i in range(4)}
    need(len(mask) == 4*len(links) and all(0 <= i < len(code) and not code[i] for i in mask),
         'overlapping fields or nonzero placeholders')
    body, ops = rows.rows.compare(t, va, code, links, table)
    calls, data = {}, {}
    for r, op in zip(links, ops, strict=True):
        off, sym, kind = r['offset'], r['symbol'], r['kind']
        need(r['addend'] == -4, 'addend')
        dst = int(op['destination'], 16) if 'destination' in op else None
        if kind == 4:
            if sym == '_Unwind_Resume':
                need((off, dst) == (3463, 0x63f0a50), 'unwind')
            else:
                need(dst == r['callee'], 'call destination')
                edge(t, va, off, dst)
                calls[off] = dst
        elif kind == 9:
            matches = [pair for key, pair in GOT.items() if sym.endswith(key)]
            need(matches == [(int(op['slot'], 16), dst)], 'GOT binding')
        else:
            need(kind == 2 and 'constant' in r, 'PC-relative data')
            data[off] = dst
    need(calls == GRAPH[va] and data == (DATA if va == BULK else {}), 'graph')
    return ops, sum(x == y for x, y in zip(code, body, strict=True)), len(code)-len(mask)


def inspect(t, path):
    first, code = outer(t, path/'outer')
    records, blob = [first], bytearray(code)
    symbols, root = inner(path/'inner', 6)
    keys = {BULK: root}
    for va, children in GRAPH.items():
        key = keys[va]
        obj, sec, start, size = symbols[key]
        code = obj.content(sec)[start:start+size]
        links = []
        for pos, kind, addend, sym in obj.relocations(sec):
            off = pos-start
            link = dict(offset=off, width=4, kind=kind, addend=addend, symbol=rows.portable(sym))
            if kind == 2:
                link.update(symbol='constant', constant=rows.rows.constant(obj, sym))
            if off in children:
                child = a.follow(symbols, key, sym)
                dst = children[off]
                need(keys.setdefault(dst, child) == child, 'inconsistent definition')
                link.update(callee=dst, unit=child[0])
            links.append(link)
        tab = '.gcc_except_table.'+key[1]
        exc = obj.content(obj.names.index(tab)) if tab in obj.names else b''
        frames = a.unwind(t, va, obj, key[1], size)
        ops, raw, equal = validate(t, va, code, links, exc)
        fails(validate, t, va, code[:-1], links, exc)
        fails(validate, t, va, bytes([code[0]^1])+code[1:], links, exc)
        fails(validate, t, va, code, links[:-1], exc)
        if exc:
            fails(validate, t, va, code, links, bytes([exc[0]^1])+exc[1:])
        if va == BULK:
            for i, r in enumerate(links):
                if r['kind'] == 2:
                    wrong = dict(r, constant=dict(bytes='ff'*16))
                    fails(validate, t, va, code, links[:i]+[wrong]+links[i+1:], exc)
            for i in range(len(links)):
                fails(validate, t, va, code, links[:i]+links[i+1:], exc)
            changed = bytearray(code)
            changed[717] ^= 1
            fails(validate, t, va, changed, links, exc)
        for off, dst in children.items():
            wrong = a.OTHER if dst == a.VOTES else dst+1
            bad = [dict(r, callee=wrong) if r['offset'] == off else r for r in links]
            fails(validate, t, va, code, bad, exc)
        records.append(dict(target=t.fdes[va], target_sha256=hash_bytes(t.body(va)), offset=len(blob),
                            length=size, source_sha256=hash_bytes(code), unit=key[0],
                            symbol=rows.portable(key[1]), relocations=links, operands=ops,
                            raw_equal=raw, unmasked=equal, frames=frames, exception=exc.hex()))
        blob.extend(code)
    need(len(set(keys.values())) == len(GRAPH), 'collapsed keys')
    return records, bytes(blob)


def control(t, path, records):
    symbols, key = inner(path/'five', 5)
    cases = []
    for va, step in [(BULK, 2211), (a.VECTOR, 62), (a.OTHER, None)]:
        obj, sec, start, n = symbols[key]
        b = obj.content(sec)[start:start+n]
        rel = list(obj.relocations(sec))
        mask = {p-start+i for p, *_ in rel for i in range(4)}
        diff = [i for i, (x, y) in enumerate(zip(b, t.body(va), strict=True)) if i not in mask and x != y]
        cases.append(dict(va=va, source=b.hex(), mask=sorted(mask), different=diff))
        if step:
            sym, = [s for p, k, add, s in rel if (p-start, k, add) == (step, 4, -4)]
            key = a.follow(symbols, key, sym)
    need([len(x['different']) for x in cases] == [0, 0, 211], 'five-unit control')
    symbols, key = inner(path/'payload', 6, True)
    obj, sec, start, n = symbols[key]
    b = obj.content(sec)[start:start+n]
    need(n == 3541 and n != records[1]['length'], 'compound key length')
    return dict(five=cases, payload=dict(size=n, source=b.hex()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    need(hash_bytes((ROOT/'artifacts/node/115/hl-node').read_bytes()) == SHA, 'digest')
    t = rows.insert.Target()
    edges = [edge(t, 0x388d4b0, 45, OUTER), edge(t, 0x38930b0, 240, BULK)]
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        path = Path(d)
        records, blob = inspect(t, path)
        need((records, blob) == inspect(t, path/'repeat'), 'two-build mismatch')
        bad = control(t, path, records)
    print('Linux x86-64 #115', SHA)
    print('rustc +1.95.0', *rows.FLAGS)
    print('VA length raw_equal unmasked fields LSDA')
    for r in records:
        print(hex(r['target']['start']), r['length'], r['raw_equal'], r['unmasked'],
              len(r['relocations']), len(bytes.fromhex(r['exception'])))
    print('Five-unit differences', [len(x['different']) for x in bad['five']])
    print('Payload length', bad['payload']['size'])
    for row in records:
        row.update(start=row['target']['start'], end=row['target']['end'],
                   source_offset=row['offset'], source_body_sha256=row['source_sha256'])
    report = dict(sha256=SHA, edges=edges, records=records, controls=bad)
    for name, data in [('census.json', (json.dumps(report, indent=1)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            need((HERE/name).read_bytes() == data, name)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    code, ev = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i, (va, size, what) in enumerate([(OUTER, 1225, '104-byte withdrawal record Vec from_iter'),
                                          (BULK, 3475, '96-byte digest vote BTreeMap bulk_push')]):
        row = records[i]
        need((row['target']['start'], row['target']['end']) == (va, va+size), 'window bounds')
        windows.append(dict(id=WINDOW_PREFIX+format(va, 'x'), target='node115', component='bridge',
                            dependency='rust-alloc', label='alloc '+what, start=va, end=va+size,
                            target_body_sha256=row['target_sha256'], source_kind='sysroot-crate rebuild',
                            source=dict(path=code, encoding='binary', offset=row['offset'], length=size,
                                        body_sha256=row['source_sha256']), evidence=ev,
                            boundary_basis='Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA',
                            relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, ev: census_sha})


if __name__ == '__main__':
    main()
