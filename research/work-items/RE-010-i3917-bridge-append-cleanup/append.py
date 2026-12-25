"""RE-010 #3917. Follow the withdrawal append's cleanup tree through object relocations."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT/'research/work-items/RE-010-i3917-bridge-withdrawal-collect'
sys.path.insert(0, str(BASE))
from compare import SHA, check_frame, edge, fails, frame, hash_bytes, need, rows, word

BULK = 0x3566190
DEDUP, VECTOR = 0x34aaf30, 0x3d65ee0
VOTES, OTHER = 0x34a4480, 0x3d54e40
EMPTY, SECOND = 0x34aedf0, 0x3d5beb0
DIGEST_NEXT, EMPTY_NEXT = 0x3911120, 0x3909ff0
# Offsets of the rel32 fields. In each object use the exact local symbol before
# removing compiler suffixes. The two Votes copies own different empty-map copies.
GRAPH = {
    DEDUP: {23: VECTOR, 52: VOTES, 73: VOTES},
    VECTOR: {62: OTHER, 141: OTHER},
    VOTES: {151: DIGEST_NEXT, 279: EMPTY_NEXT, 312: EMPTY},
    OTHER: {151: DIGEST_NEXT, 279: EMPTY_NEXT, 312: SECOND},
    EMPTY: {119: EMPTY_NEXT}, SECOND: {119: EMPTY_NEXT},
    DIGEST_NEXT: {}, EMPTY_NEXT: {},
}
SLOTS = {'sdallocx': (0x64df4a0, 0x635de30), '16panic_in_cleanup': (0x64df4c0, 0x1680cab),
         '13unwrap_failed': (0x64df830, 0x1680c10)}


def build(path, units):
    path.mkdir()
    prelude, _ = (BASE/'probe.rs').read_text().split('fn main()')
    source = prelude.replace('../../../src/', str(ROOT/'src')+'/') + (HERE/'entries.rs').read_text()
    (path/'p.rs').write_text(source)
    subprocess.run(['rustc', '+1.95.0', *rows.FLAGS, '--cfg', 'cleanup',
                    f'-Ccodegen-units={units}', '--out-dir', path, path/'p.rs'], check=True)
    objects = [rows.insert.Object(o) for o in sorted(path.glob('*.o'))]
    symbols = {}
    for i, obj in enumerate(objects):
        obj.others = objects
        for n, kind, sec, v, size in obj.symbols:
            if kind == 2 and sec and size:
                symbols[i, n] = obj, sec, v, size
    return symbols


def unique(symbols, *parts):
    key, = [key for key in symbols if all(p in key[1] for p in parts)]
    return key


def follow(symbols, key, sym):
    if sym.startswith('.text.'):
        dest = key[0], sym[6:]
        need(dest in symbols, 'missing local section')
        return dest
    dest, = [k for k in symbols if k[1] == sym]
    return dest


def unwind(t, va, obj, name, size):
    if t.fdes[va]['lsda']:
        return check_frame(t, va, *frame(obj, name, size))
    j = obj.names.index('.eh_frame')
    data = obj.content(j)
    at, = [i for i, k, a, s in obj.relocations(j) if (k, a, s) == (2, 0, '.text.'+name)]
    cie = at-4-word(data, at-4)
    f = data[at-8:at-4+word(data, at-8)]
    c = data[cie:cie+4+word(data, cie)]
    a, b = (t.fdes[va][k] for k in ('fde', 'cie'))
    x, y = [t.read(p, 4+word(t.read(p, 4), 0)) for p in (a, b)]
    need(x[:4] == f[:4] and x[12:] == f[12:] and word(x, 12) == size and
         a+4-word(x, 4) == b and a+8+word(x, 8) == va and y == c and x[16] == 0, 'plain CFI')
    return dict(fde=x.hex(), cie=y.hex(), obj_fde=f.hex(), obj_cie=c.hex())


def validate(t, va, code, links, table):
    mask = {r['offset']+i for r in links for i in range(4)}
    need(len(mask) == 4*len(links) and all(0 <= i < len(code) and code[i] == 0 for i in mask),
         'overlap, range or nonzero object field')
    body, ops = rows.rows.compare(t, va, code, links, table)
    calls = {}
    for link, op in zip(links, ops, strict=True):
        off, kind, sym = (link[x] for x in ('offset', 'kind', 'symbol'))
        need(link['addend'] == -4, 'addend')
        dest = int(op['destination'], 16)
        if kind == 9:
            want, = [pair for name, pair in SLOTS.items() if sym.endswith(name)]
            need((int(op['slot'], 16), dest) == want, 'slot')
        elif kind == 2:
            need(sym == 'constant' and va in (DIGEST_NEXT, EMPTY_NEXT) and
                 dest == {911: 0x646ebc0, 926: 0x646ec38, 807: 0x646ebc0, 822: 0x646ec38}[off],
                 'panic location')
        elif kind == 4 and sym == '_Unwind_Resume':
            need(dest == 0x63f0a50, 'unwind')
        else:
            need(kind == 4 and dest == link['callee'], 'callee')
            opcode = 0xe9 if (va, off) == (DEDUP, 52) else 0xe8
            need(body[off-1] == opcode and va+off+4+word(body, off) == dest, 'direct branch')
            calls[off] = dest
    need(calls == GRAPH[va], 'call graph')
    return ops, sum(x == y for x, y in zip(code, body, strict=True)), len(body)-len(mask)


def control(t, path):
    # The three-unit build has a matching Votes copy, but not at the
    # destination selected by the owning vector iterator.
    symbols = build(path, 3)
    key = unique(symbols, 'drop_in_place', '15DedupSortedIter', '7Payload', '5Votes')
    result = []
    for dst, route in [(VOTES, [52]), (OTHER, [23, 62])]:
        k = key
        for off in route:
            obj, sec, start, _ = symbols[k]
            sym, = [s for pos, kind, a, s in obj.relocations(sec)
                    if (pos-start, kind, a) == (off, 4, -4)]
            k = follow(symbols, k, sym)
        obj, sec, start, size = symbols[k]
        code = obj.content(sec)[start:start+size]
        mask = set()
        for pos, kind, a, _ in obj.relocations(sec):
            need(kind in (4, 9) and a == -4 and 0 <= pos-start <= size-4, 'control RELA')
            mask.update(range(pos-start, pos-start+4))
        diff = [i for i, (x, y) in enumerate(zip(code, t.body(dst), strict=True)) if i not in mask and x != y]
        result.append(dict(target=dst, route=route, unit=k[0], symbol=rows.portable(k[1]),
                           source=code.hex(), mask=sorted(mask), different=diff))
    need([len(r['different']) for r in result] == [0, 211], 'three-unit negative control')
    return result


def inspect(t, path):
    symbols = build(path, 4)
    bulk = unique(symbols, '9bulk_push', '7Payload', '5Votes')
    obj, sec, start, size = symbols[bulk]
    negative = obj.content(sec)[start:start+size]
    need(size == 2555 and len(t.body(BULK)) == 3475, 'append extents')
    name, = [s for off, k, a, s in obj.relocations(sec) if (off-start, k, a) == (2535, 4, -4)]
    root = follow(symbols, bulk, name)
    need(root == unique(symbols, 'drop_in_place', '15DedupSortedIter', '7Payload', '5Votes'), 'root')
    keys = {DEDUP: root}
    blob = bytearray()
    records = []
    for va, children in GRAPH.items():
        key = keys[va]
        obj, sec, start, size = symbols[key]
        code = obj.content(sec)[start:start+size]
        links = []
        for pos, k, add, sym in obj.relocations(sec):
            off = pos-start
            need(0 <= off < size, 'function section')
            link = dict(offset=off, kind=k, addend=add, symbol=rows.portable(sym))
            if k == 2:
                link.update(symbol='constant', constant=rows.rows.constant(obj, sym))
            if off in children:
                child = follow(symbols, key, sym)
                dst = children[off]
                need(keys.setdefault(dst, child) == child, 'shared symbol')
                link.update(callee=dst, unit=child[0])
            links.append(link)
        table_name = '.gcc_except_table.'+key[1]
        exc = obj.content(obj.names.index(table_name)) if table_name in obj.names else b''
        meta = unwind(t, va, obj, key[1], size)
        ops, raw, equal = validate(t, va, code, links, exc)
        fails(validate, t, va, code[:-1], links, exc)
        fails(validate, t, va, bytes([code[0]^1])+code[1:], links, exc)
        fails(validate, t, va, code, links[:-1], exc)
        if exc:
            fails(validate, t, va, code, links, bytes([exc[0]^1])+exc[1:])
        for off, dst in children.items():
            other = {VOTES: OTHER, OTHER: VOTES, EMPTY: SECOND, SECOND: EMPTY}.get(dst)
            if other:
                bad = [dict(r, callee=other) if r['offset'] == off else r for r in links]
                fails(validate, t, va, code, bad, exc)
        records.append(dict(target=t.fdes[va], target_sha256=hash_bytes(t.body(va)), offset=len(blob),
                            length=size, source_sha256=hash_bytes(code), unit=key[0],
                            symbol=rows.portable(key[1]), relocations=links, operands=ops,
                            raw_equal=raw, unmasked=equal, frames=meta, exception=exc.hex()))
        blob.extend(code)
    need(len(set(keys.values())) == len(GRAPH), 'copies collapsed')
    return records, bytes(blob), negative


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    need(hash_bytes((ROOT/'artifacts/node/115/hl-node').read_bytes()) == SHA, 'digest')
    t = rows.insert.Target()
    edges = [edge(t, 0x38930b0, 240, BULK)]
    for off, dest in [(919, DIGEST_NEXT), (1063, EMPTY_NEXT), (2211, VECTOR), (3397, 0x36e1920),
                      (3421, VOTES), (3442, VOTES), (3455, DEDUP)]:
        edges.append(edge(t, BULK, off, dest))
        fails(edge, t, BULK, off, dest+1)
    edges.append(edge(t, 0x36e1920, 119, EMPTY_NEXT))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        bad = control(t, Path(tmp)/'control')
        rec, blob, negative = inspect(t, Path(tmp)/'one')
        need((rec, blob, negative) == inspect(t, Path(tmp)/'two'), 'build repeat')
    print('RE-010 #3917 Linux x86-64 node #115', SHA)
    print('rustc +1.95.0', *rows.FLAGS, '--cfg cleanup -Ccodegen-units=4 --out-dir DIR DIR/p.rs')
    print('0x3566190 mismatch target', len(t.body(BULK)), 'source', len(negative))
    for r in rec:
        print(hex(r['target']['start']), r['length'], r['raw_equal'], r['unmasked'],
              len(r['relocations']), len(bytes.fromhex(r['exception'])))
    print('Total', *(sum(r[k] for r in rec) for k in ('length', 'raw_equal', 'unmasked')),
          sum(len(r['relocations']) for r in rec))
    print('CGU 3 votes non-RELA differences', [len(r['different']) for r in bad])
    layouts = {}
    for r in rec:
        key = (r['source_sha256'], tuple(link['offset'] for link in r['relocations']))
        layouts.setdefault(key, []).append(r['target']['start'])
    need(len(layouts) == 6 and [v for v in layouts.values() if len(v) > 1] ==
         [[VOTES, OTHER], [EMPTY, SECOND]], 'twin groups')
    print('Distinct object layouts', len(layouts))
    report = dict(sha256=SHA, edges=edges, records=rec, layouts=list(layouts.values()), control=bad, unmatched=dict(target=t.fdes[BULK],
                  target_sha256=hash_bytes(t.body(BULK)), source=negative.hex(), source_sha256=hash_bytes(negative)))
    for name, data in [('records.json', (json.dumps(report, indent=1)+'\n').encode()), ('bodies.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            need((HERE/name).read_bytes() == data, name)
    print('Two builds and controls passed')


if __name__ == '__main__':
    main()
