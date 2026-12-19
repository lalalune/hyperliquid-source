"""RE-012 #3927. Check one build from the listing wrapper to the I/O destructor."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path('research/work-items/RE-012-node115-node-time-lock-directory')
sys.path.insert(0, str(ROOT/'bypass'))
from bypass import (IO, IO_DROP, IO_INNER, IO_TABLE, LAZY, LIST, OWNED, PARTIAL,
                    RESUME, Base, GOT, c, controls, digest, fmt, operands,
                    reject, require, routes, symbol)

LENGTHS = {LIST: 203, IO: 100, OWNED: 146, IO_INNER: 209, IO_DROP: 101, PARTIAL: 70}
COLLECTORS = {0x15b5b00: (1381, 242), 0x15b59e0: (1336, 274)}
EXPECTED = {23: 0x64e0970, 71: 0x15b5b00, 169: 0x15b59e0, 188: IO}


def compare(folder, m, eh, frames, before):
    o = c.Objects(Base(folder))
    names = {LIST: o.find('non_directories17')}
    rows, unmatched, dispatch = {}, {}, {}
    for va, length in LENGTHS.items():
        name = names[va]
        e, idx, body = o.text(name)
        native = m.read(va, length)
        links = o.links(e, idx)
        refs = operands(native, va)
        require(len(body) == length and links.keys() == refs.keys(), 'extent or fields')
        controls(body, va, refs, native)
        if va == LIST:
            require(refs == EXPECTED and m.relative[refs[23]] == 0x5c9ca30, 'wrapper')
            reject(lambda: c.place(body, va, {**refs, 169: 0x15b58c0}.items(), native))
        else:
            old = before['code'][str(va)]
            require(old['body'] == body.hex() and old['target'] == native.hex()
                    and refs == {x[0]: x[-1] for x in old['edges']}, 'callee drift')
        edges = []
        for off, (kind, add, s) in sorted(links.items()):
            dst, role = refs[off], symbol(e, s)
            require(add == -4, 'addend')
            edges.append((off, kind, add, role, dst))
            if dst == IO_TABLE:
                require(va == OWNED and kind == 2, 'constructor')
                raw = fmt.literal(e, s)
                methods = o.links(e, s['st_shndx'])
                require(len(raw) == 48 and set(methods) == set(range(0, 48, 8)), 'table')
                slots = {k: m.relative[dst+k] for k in methods}
                c.check_table(m, dst, raw, slots)
                for pos, label in zip(sorted(slots), c.ROLES, strict=True):
                    typ, delta, method = methods[pos]
                    sym = symbol(e, method)
                    require((typ, delta) == (1, 0) and label in sym, 'dispatch role')
                    dispatch[pos] = (slots[pos], sym)
                require(slots[0] == IO_DROP, 'first slot')
                names[IO_DROP] = dispatch[0][1]
                reject(lambda: c.check_table(m, dst, raw, {**slots, 0: slots[32]}))
            elif kind == 9:
                target, label = (0x5c9ca30, '8read_dir') if va == LIST else GOT[dst]
                require(label in role and m.relative[dst] == target, 'slot')
            else:
                require(kind == 4 and names.setdefault(dst, role) == role, 'callee name')
        rows[va] = dict(symbol=name, body=body.hex(), target=native.hex(), edges=edges,
                        unwind=c.metadata(o, e, idx, body, m, eh, frames, va))
    require('LazyLock' in names[LAZY] and names[RESUME] == '_Unwind_Resume'
            and 'io..error' in names[IO_INNER], 'helper identity')
    for va, (size, length) in COLLECTORS.items():
        e, idx, body = o.text(names[va])
        require('FromIterator' in names[va] and len(body) == size, 'collector')
        unmatched[va] = dict(source=body.hex(), target=m.read(va, length).hex(),
                             name=names[va], frame=frames[va],
                             refs=[(p,k,a,symbol(e,s)) for p,(k,a,s) in sorted(o.links(e,idx).items())])
    return dict(rows=rows, dispatch=dispatch, unequal=unmatched)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    before = json.loads((ROOT/'bypass/records.json').read_bytes())
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA == before['target_sha256'], 'target')
    old = before['mismatch'][str(LIST)]
    require(len(bytes.fromhex(old['source'])) == 197 and old['source_offset'] == 182
            and old['native'] == m.read(LIST, 203).hex(), 'negative')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, records = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in records}
    require(routes(m, frames) == before['caller_sha256'], 'alerter')
    for va, length in {**LENGTHS, **{k: v[1] for k, v in COLLECTORS.items()}}.items():
        require(frames[va]['end'] == va+length and
                [r for r in records if r['start'] < va+length and va < r['end']] == [frames[va]],
                'unique FDE')
    a, b = [compare(d, m, eh, frames, before) for d in (args.first, args.second)]
    require(a == b, 'build drift')
    raw = (json.dumps(dict(target_sha256=sha, **a), sort_keys=True, separators=(',', ':'))+'\n').encode()
    path = Path(__file__).with_name('records.json')
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'replay')
    print('RE-012 #3927 node #115', sha)
    print('Two builds, records', digest(raw))
    for va, row in a['rows'].items():
        b, t = bytes.fromhex(row['body']), bytes.fromhex(row['target'])
        print(hex(va), 'raw', sum(x == y for x, y in zip(b,t,strict=True)),
              'fields', len(row['edges']), 'placed', len(t))
    for va, sizes in COLLECTORS.items():
        print(hex(va), 'unequal extents', *sizes)


if __name__ == '__main__':
    main()
