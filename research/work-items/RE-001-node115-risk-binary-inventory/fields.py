#!/usr/bin/env python3
"""Relocation fields of the functions that inventory.tsv counts as owned. See README.md.

  fields.py --write ROWS.json.gz   relocations.json.xz (the records of the registry rows), fields.tsv and fields.json
  fields.py --check                every row and total again from relocations.json.xz, #115 and the tables of this packet; controls

fields.tsv has one row per field that is not settled:
  open       the row still masks it; `destination` is where #115 points there, `reaches` what stands there, `window` the registered window of it
  misplaced  a filled field that is not on an operand of its type, or reaches the inside of a function or nothing
Filled fields that sit on an operand of their type and reach a function, an import or data are only counted. That does not show that the compiled operand meant the
same thing; audit/ compares the contents, and calls.tsv lists the callees."""
import collections, csv, gzip, json, lzma, sys

import inventory as I

sys.path[:0] = [str(I.ROOT / 'research/work-items/RE-001-node115-relocation-engine')]
import engine as E  # noqa: E402

COLUMNS = 'start offset type operand state destination reaches window owner'.split()


def records(rows):
    """{start: [fields still masked, fields filled since the oldest candidate that recorded them, evidence of that candidate]}"""
    files, out, im = E.Files(60), {}, E.Image()
    slim = lambda x: {k: x[k] for k in ('offset', 'addend', 'relaxation', 'tls_offset') if k in x} | {'kind': E.kind_of(x)}  # noqa: E731
    for w in rows:
        left, size = [slim(x) for x in files.fields(w.get('relocations'))[0]], w['end'] - w['start']
        body, want = files.body(w['source'], size), im.read(w['start'], size)
        if body == want:  # a raw-equal row that still lists its fields: they are filled
            left = []
        have, was, path = {x['offset'] for x in left}, [], ''
        for c in files.chain(w):
            if ref := c.get('relocations'):
                got = [slim(x) for x in files.fields(ref)[0]]
                if len(got) >= len(was) and (c is w or same(files, im, w, c, got)):
                    was, path = got, ref['path'] if isinstance(ref, dict) else 'in the row'
        out['%#x' % w['start']] = [left, [x for x in was if x['offset'] not in have], path]
    return out


def same(files, im, w, c, fields):
    """The older candidate is the same compile: equal to #115 outside its own fields. An older, different compile says nothing about the fields of the row."""
    size = w['end'] - w['start']
    body, want, near = files.body(c['source'], size), im.read(w['start'], size), set()
    for x in fields:
        near |= set(range(x['offset'] - 4, x['offset'] + 4)) if x.get('relaxation') else set(range(x['offset'], x['offset'] + 4))
        near |= set(range(x['offset'] - 4, x['offset'] + 12)) if x['kind'] == 19 else set()
    return all(p == q or i in near for i, (p, q) in enumerate(zip(body, want)))


def table(saved, calls, data, size):
    """-> rows, counters"""
    im, rows, n = E.Image(), [], collections.Counter()
    for a, (left, was, _) in sorted(saved.items(), key=lambda x: int(x[0], 16)):
        start = int(a, 16)
        code = im.read(start, size[start])
        ops, listing = E.decode(code, start)
        blocks, offs = {x[0] for x in listing}, {x['offset'] for x in left + was}
        n['functions with a row'] += 1
        n['functions with an open field'] += bool(left)
        n['functions whose rows record no field'] += not left and not was
        for state, xs in (('open', left), ('filled', was)):
            for x in xs:
                off, kind = x['offset'], E.KIND_NAMES.get(x['kind'], str(x['kind']))
                op = ops.get(off)
                # A GOTPCRELX load of a local address is an lea in the linked file, and a compiled PC32 may be a branch: read the type from the linked operand too.
                if x['kind'] == 19 or x['kind'] == 4 and off - 8 in offs and op and op[0] != 'branch':
                    n[state + ', thread-local pair'] += 1
                    continue
                if op is None:
                    got = 'not a four-byte operand'
                elif not (E.allowed(x, op[0], op[2]) or E.allowed(x | {'relaxation': 'gotpcrelx-mov-lea'}, op[0], op[2]) or E.allowed(x | {'relaxation': 'gotpcrelx-call'}, op[0], op[2])):
                    got = '%s on a %s operand of %s' % (kind, op[0], op[2])
                else:
                    y = x if x['kind'] not in E.GOT_KINDS or op[2] != 'lea' and op[0] == 'rip' else x | {'relaxation': 'gotpcrelx-mov-lea'}
                    got = E.judge(im, start, listing, y, op[0], op[1] - off, blocks)
                if state == 'filled' and not isinstance(got, str):
                    n['filled, on an operand of its type, reaches ' + got[2]] += 1
                    continue
                n[state if state == 'open' else 'misplaced'] += 1
                va, final, what = ('', '', got) if isinstance(got, str) else got
                key = '%#x' % final if isinstance(final, int) else final
                w = calls.get(key) or data.get(key) or ('', '')
                n['open, destination ' + ('unknown' if isinstance(got, str) else 'an import' if final and not isinstance(final, int) else 'in a registered window' if w[0] else 'without a window')] += state == 'open'
                rows.append([a, '+%d' % off, kind, op[0] if op else '', 'open' if state == 'open' else 'misplaced', key if key else '', what, *w])
    return rows, {k: v for k, v in sorted(n.items()) if v}


def known():
    calls = {r['target']: (r['label'][:90] or r['compare_state'], r['owner']) for r in I.read('calls.tsv') if r['compare_state'] != 'none'}
    for r in I.read('inventory.tsv'):  # a function that calls itself is not in calls.tsv
        if I.counted(r) and r['compare_state'] != 'none':
            calls.setdefault(r['start'], (r['label_on_main'][:90], r['owner_on_main']))
    return calls, {r['address']: (r['window'], r['owner']) for r in I.read('data.tsv') if r['window']}


def main():
    size = {int(r['start'], 16): int(r['bytes']) for r in I.read('inventory.tsv')}
    own = {r['start'] for r in I.read('inventory.tsv') if I.counted(r)}
    store = I.HERE / 'relocations.json.xz'
    if sys.argv[1:2] == ['--write']:
        rows = json.loads(gzip.decompress(open(sys.argv[2], 'rb').read()))[0]
        saved = records([w for w in rows if '%#x' % w['start'] in own])
        store.write_bytes(lzma.compress(json.dumps(saved, separators=(',', ':'), sort_keys=True).encode(), preset=9))
    elif sys.argv[1:] != ['--check']:
        raise SystemExit(__doc__)
    saved = json.loads(lzma.decompress(store.read_bytes()))
    rows, n = table(saved, *known(), size)
    out = I.text(COLUMNS, rows)
    if sys.argv[1] == '--write':
        (I.HERE / 'fields.tsv').write_text(out)
        (I.HERE / 'fields.json').write_text(json.dumps(n, indent=2, sort_keys=True) + '\n')
        print(json.dumps(n, indent=2, sort_keys=True))
        return
    from checks import need
    need(set(saved) <= own, 'the records of %d rows belong to owned functions' % len(saved))
    need(out == (I.HERE / 'fields.tsv').read_text() and n == json.loads((I.HERE / 'fields.json').read_text()), 'fields.tsv (%d rows) and fields.json follow from the records and #115' % len(rows))
    a = next(k for k, v in saved.items() if any(x['kind'] == 2 for x in v[1]))
    moved = {a: [saved[a][0], [x | {'offset': x['offset'] + 1} for x in saved[a][1]], '']}
    bad = table(moved, *known(), size)[0]
    need(len(bad) >= len([x for x in saved[a][1] if x['kind'] == 2]), 'control: fields moved by one byte are misplaced (%d in %s)' % (len(bad), a))
    a = next(k for k, v in saved.items() if v[0])
    need(table({**saved, a: [[], saved[a][1], '']}, *known(), size)[1] != n, 'control: a dropped open field changes the totals')


if __name__ == '__main__':
    main()
