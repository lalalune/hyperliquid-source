"""Compile-only counterfactual for the upper tag and its two cold calls."""
from pathlib import Path
from headers import (ROOT, HERE, argparse, h, sha, check, json, struct, tempfile,
                     placement, build, header, three)


def compare_tag(t, slots, funcs, tag, r, ns):
    o, i = r.get(funcs, tag)
    b = o.section(i)
    check(b.hex() == ns['body'], 'tag and fraction')
    frame = h.frame['extract_frame'](o, i)
    fields = list(h.bundle['relocations'](o, i))
    z = t.body(r.NS, len(b))
    for field, old, (_, _, _, ref) in zip(fields, ns['relocations'], o.rel[i], strict=True):
        check(all(old[k] == v for k, v in field.items() if k != 'symbol'), 'field shape')
        field['destination'] = old['destination']
        if field['type'] == 2:
            field['data'] = r.data(t, slots, funcs, o, i, ref, int(field['destination'], 16),
                                   r.NS, h.decode(z))
            check(field['data'] == old['data'], 'table')
        else:
            check(field['type'] == 9 and field['symbol'] == old['symbol'], 'GOT symbol')
    three['check_body'](r.NS, b, z, fields)
    row = dict(ns, **frame, relocations=fields, symbols=[tag])
    h.frame['verify_records'](dict(target=r.TARGET, windows=1, rows=[row]), t)
    return dict(symbol=tag, body=b.hex(), relocations=fields, **frame)


def capture(t, slots):
    r = placement(True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = r.chrono(out)
        builds = []
        for mask in (3, 0, 1, 2):
            built = build(out/str(mask), lib, r, True, mask=mask)
            funcs, o, i, name = built
            rows = r.trace(t, slots, funcs)['rows']
            ns, = [row for row in rows if row['start'] == hex(r.NS)]
            fields = list(h.bundle['relocations'](o, i))
            check(fields[3]['symbol'] == r.entry(funcs) and '7variant' in fields[4]['symbol'], 'paths')
            tag = compare_tag(t, slots, funcs, fields[4]['symbol'], r, ns)
            b = o.section(i)
            if mask == 3:
                root = header(t, h.HIGH, built)
                h.controls(t, h.HIGH, root)
                three['controls'](t, root, b)
                check(root['helpers']['7variant']['relocation_qualified'], 'variant')
                rec = dict(target=r.TARGET, windows=8, rows=[root]+rows, tag=tag, controls=builds)
            else:
                check(len(b) == 1677 and tag['body'] == rec['tag']['body'], 'control')
                builds.append(dict(mask=mask, symbol=name, body=b.hex(), relocations=fields,
                                   tag_sha256=sha(bytes.fromhex(tag['body']))))
        return rec


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](buf)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    rec = capture(t, slots)
    check(rec == capture(t, slots), 'repeat')
    print('frames', h.frame['verify_records'](rec, t))
    prior = json.loads((HERE/'records.json').read_text())
    check(prior['target'] == rec['target'], 'baseline digest')
    for row in rec['rows']:
        base, = [x for x in prior['rows'] if x['start'] == row['start']]
        check(base['body'] == row['body'], 'same code')
    print('both helpers 1654/243, matching header, tag, fraction, table, GOT targets and unwind')
    for ctl in rec['controls']:
        print('mask', ctl['mask'], len(ctl['body'])//2, 'tag', ctl['tag_sha256'])
    raw = (json.dumps(rec, indent=1)+'\n').encode()
    path = HERE/'variant.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
