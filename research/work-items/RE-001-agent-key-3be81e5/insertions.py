"""RE-001 #3914. Follow the schedule probe's tree and reserve paths in the same ELF."""
import argparse
import json

from check import HERE, Path, check, digest, m, require, trees
import rehash


def collect(node, root):
    doc, body = check(node, root)
    require(doc['text_sha256'] == trees.SCHEDULE and body == (HERE/'body.bin').read_bytes()
            and json.loads(json.dumps(doc)) == json.loads((HERE/'records.json').read_text()), 'schedule replay')
    return insertions(node, root, doc)


def insertions(node, root, doc):
    path = root/'release/pending_prune'
    img = m.Image(path)
    bindings = {}
    for r in doc['references']:
        if r['target_va'] in bindings:
            raise ValueError('duplicate binding target %#x' % r['target_va'])
        bindings[r['target_va']] = r['source_va']
    rows, totals = rehash.analyse(node, path, allocator=True, range_caller=bindings)
    seen, raw, records = {}, bytearray(), []
    for row in rows:
        x, y, q = row['start'], row['linked'], row['comparison']
        require(q['relocation_qualified'] and q['equal_non_relocation_bytes'] == q['non_relocation_bytes'],
                'helper comparison')
        data = img.read(y, q['bytes'])
        if x in seen:
            require(x == 0x43bd550 and seen[x] != y, 'unexpected twin')
        if x in bindings:
            require(y == bindings[x], 'parent edge')
        if x == 0x34bd400:
            a, b = [bytes.fromhex(row[k+'_frame']['fde_hex']) for k in ('target', 'source')]
            require(a[12:17] == b[12:17] and a[21:] + bytes(4) == b[21:], 'split padding')
        records.append(dict(target=x, linked=y, size=len(data), offset=len(raw), sha256=digest(data),
                            raw=q['raw_equal_bytes'], outside=q['non_relocation_bytes'], twin=x in seen,
                            fields=[(r['offset'], r['type'], r['target'], r['linked']) for r in row['fields']],
                            rejected=row['rejected'], target_frame=row['target_frame'], source_frame=row['source_frame']))
        seen.setdefault(x, y)
        raw.extend(data)
    require(len(rows) == 23 and len(seen) == 22 and len(set(seen.values())) == 22, 'insert count')
    existing = {r['start']: r['comparison'] for r in doc['helpers'] + doc['retains']}
    existing.update({r['loop']: r['loop_comparison'] for r in doc['retains']})
    require(existing.keys() & seen.keys() == {0x3900d60}, 'overlap')
    shared = next(h for h in doc['helpers'] if h['start'] == 0x3900d60)
    require(shared['linked'] == seen[shared['start']], 'shared insertion')
    del existing[shared['start']]
    for key in totals:
        totals[key] += sum(q[key] for q in existing.values())
    require(len(existing) + len(seen) == 39 and totals['bytes'] == 25147, 'union scope')
    return dict(target_sha256=trees.SHA, text_sha256=doc['text_sha256'], union=totals, rows=records), bytes(raw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('directory', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = m.Image(m.ROOT/'artifacts/node/115/hl-node')
    require(digest(node.data) == trees.SHA, 'node')
    a, b = [collect(node, args.directory/d) for d in ('first', 'second')]
    require(a == b, 'build drift')
    result, raw = a
    print('node #115', trees.SHA, 'two links', trees.SCHEDULE)
    for r in result['rows']:
        print(hex(r['target']), hex(r['linked']), r['raw'], '/', r['size'], 'raw,', r['outside'],
              'outside', len(r['fields']), 'fields,', r['rejected'], 'controls',
              'duplicate' if r['twin'] else 'counted')
    print('39 distinct helpers and loops', result['union'])
    for name, data in [('trees.bin', raw), ('trees.json', (json.dumps(result, indent=2)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


if __name__ == '__main__':
    main()
