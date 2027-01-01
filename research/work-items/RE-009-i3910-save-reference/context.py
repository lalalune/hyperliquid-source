"""Check a second prune link, its three scanner bodies and the remaining two helpers."""
from collections import Counter
import copy
import json
from replay import (HERE, LOAD, TARGET, WORK, Link, check, checkpoint, collect, mask,
                    refs, require, sha, uc, verify)

CONTEXT = HERE/'context.json'
SCANNERS = (0x25d3f20, 0x4468e30, 0x59ffa30)


def find(row, offset):
    f, = [f for f in row['fields'] if f['offset'] == offset]
    return f


def scan(target, folder):
    link = Link(folder/'probe')
    rows = refs.windows(folder, target, SCANNERS, refs.placer.library())
    for r in rows:
        del r['body']
        start = link.caller(r)
        r['object'] = checkpoint.original(folder, r)
        r['link'] = {'start': hex(start), 'code': link.read(start, r['bytes']).hex(),
                     'image_sha256': sha(link.elf.data), 'frame': checkpoint.frame(link, start)}
        for f in r['fields']:
            f['linked'] = checkpoint.linked_field(link, start, f, target)
        drop = find(r, 0xb61 if r['start'] == '0x4468e30' else 0xd5c)
        d = drop['linked']
        d['calls'] = [checkpoint.descendant(link, int(d['to'], 16), target, int(drop['to'], 16), [off])[0]
                      for off in (98, 135)]
    return sorted(rows, key=lambda r: int(r['start'], 16))


def scan_check(target, rows, prune):
    old, placed = checkpoint.baseline()
    blob = (LOAD/'records.json').read_bytes()
    require(sha(blob) == 'd70a3c08ebdfff30787ddb37669fb0257ab919973cb2f3baf8388e02f1eff9c2', 'scanner baseline')
    prior = {int(r['start'], 16): r for r in json.loads(blob)}
    require([int(r['start'], 16) for r in rows] == list(SCANNERS), 'scanner contexts')
    cells, changes = set(), Counter()
    for row in rows:
        va = int(row['start'], 16)
        older = prior[va]
        checkpoint.check(target, placed, old, older)
        obj, linked = checkpoint.check(target, placed, old, row)
        require(row['symbol'] == older['symbol'] and
                row['link']['image_sha256'] == prune['link']['image_sha256'], 'scanner identity')
        for prev, now in zip(older['fields'], row['fields'], strict=True):
            require((prev['offset'], prev['delta'], prev['to']) == (now['offset'], now['delta'], now['to']),
                    'scanner referent')
            if prev['class'] in refs.SAME:
                require(now['class'] in refs.SAME, 'scanner regression')
            elif prev['class'] == 'cell':
                require(now['class'] == 'cell', 'scanner writable state')
                cells.add(tuple(sorted(now['linked']['cell'].items())))
            else:
                changes['resolved' if now['class'] in refs.SAME else 'remaining'] += 1
                if now['class'] in refs.SAME:
                    require(now['to'] in ('0x24495b0', '0x3909c40', '0x51ded00',
                                          '0x2472d50', '0x392f780', '0x524ebc0'), 'iterator or drop')
                else:
                    require(va == 0x25d3f20 and now['to'] == '0x2a02000' and
                            now['linked']['chain'][-1]['target'] == '0x29e1900', 'Anyhow message cleanup')
        drop = find(row, 0xb61 if va == 0x4468e30 else 0xd5c)
        calls = drop['linked']['calls']
        require(drop['class'] == 'code' and [c['offset'] for c in calls] == [98, 135], 'both drop calls')
        for c in calls:
            dest = int(drop['to'], 16)
            leaf, _ = target.destination(dest, c['offset'], 4, 0)
            require(target.read(dest+c['offset']-1, 1) == b'\xe8' and c['target'] == hex(leaf) and
                    c['bytes'] == c['target_bytes'] == target.elf.fdes[leaf]['end'] - leaf == 938,
                    'iterator under map drop')
            edges = [f for f in row['fields'] if f['to'] == c['target']]
            require(len(edges) == 4 and all(f['linked']['to'] == c['linked'] and f['class'] == 'code'
                    and 'dying_next' in f['compiled']['function'] for f in edges), 'same linked iterator')
        print(row['start'], 'scanner object equal', obj, 'linked equal', linked, '/', row['bytes'],
              'fields', dict(sorted(Counter(f['class'] for f in row['fields']).items())))
    require(len(cells) == 1 and dict(next(iter(cells)))['init_size'] == 2122, 'scanner argument initializer')
    require(changes == {'resolved': 15, 'remaining': 3}, 'scanner delta')
    require(find(prune, 0x28)['linked']['to'] == rows[1]['link']['start'] and
            find(prune, 0x28)['compiled']['sha256'] == rows[1]['sha256'], 'prune to vector scanner')
    require(rows[0]['link'] == rows[2]['link'], 'shared selector context')
    print('separate scanner delta against load-reference', dict(changes), verify.summary(rows))


def offset_calls(target, field):
    # The formatter uses the same OffsetFormat helper at six call sites.
    start = int(field['to'], 16)
    return [o for o in field['compiled']['fields'] if target.read(start+o-1, 1) == b'\xe8'
            and target.destination(start, o, 4, 0)[0] == 0x41c9110]


def offset_body(target, folder, prune):
    field = find(prune, 0x1eb)
    image = Link(folder/'probe')
    entry = int(field['linked']['to'], 16)
    calls = offset_calls(target, field)
    addr, = {image.destination(entry, off, 4, 0)[0] for off in calls}
    size = image.elf.fdes[addr]['end']-addr
    body = image.read(addr, size)
    name = refs.plain(image.elf.names[addr])
    require('OffsetFormat' in name and size == 1791, 'time zone helper')
    matches = set()
    for path in folder.glob('*.o'):
        obj = uc.Object(path.read_bytes())
        for names, sec, pos, n in obj.functions():
            if n != size or name not in map(refs.plain, names):
                continue
            raw, rel = obj.body(sec, pos, n)
            require(all(width == 4 for _, width in rel), 'time zone RELAs')
            offsets = tuple(sorted(off for off, _ in rel))
            if raw == mask(body, offsets):
                matches.add(offsets)
    offsets, = matches
    return {'start': hex(addr), 'name': name, 'calls': calls, 'offsets': list(offsets),
            'bytes': mask(body, offsets).hex()}


def check_offsets(target, primary, alternate, records):
    require(find(primary, 0x1eb)['compiled'] == find(alternate, 0x1eb)['compiled'],
            'same 14641-byte formatting body')
    a, b = records
    require(a['name'] == b['name'] and a['offsets'] == b['offsets'], 'time zone helper identity')
    for row, witness in zip((primary, alternate), records, strict=True):
        calls = offset_calls(target, find(row, 0x1eb))
        require(calls == witness['calls'] and len(calls) == 6, 'time zone call offsets')
    expected = mask(target.read(0x41c9110, 1791), a['offsets'])
    left, right = bytes.fromhex(a['bytes']), bytes.fromhex(b['bytes'])
    require(target.elf.fdes[0x41c9110]['end'] == 0x41c9110+1791 and
            right == expected and mask(left, a['offsets']) == left, 'time zone helper content')
    diff = [i for i, (x, y) in enumerate(zip(left, right, strict=True)) if x != y]
    require(len(diff) == 8, 'time zone instruction order')
    print('0x41cae90 six calls to 0x41c9110, clock helper differences in 6 versus 4 CGUs', diff)


def messagepack(target, row):
    folder = WORK/'RE-002-node115-thinlto-std-vendor-census-units'
    db = json.loads((folder/'records.json').read_bytes())
    record, = [r for r in db['models'] if r['address'] == '0x3d517e0']
    body = (folder/'bodies.bin').read_bytes()
    actual = target.read(0x3d517e0, 626)
    offsets = [r['offset'] for r in record['fields']]
    require(db['target_sha256'] == TARGET and len(offsets) == 8 and
            target.elf.fdes[0x3d517e0]['end'] == 0x3d517e0+626 and
            sha(body) == record['body_sha256'] and sha(actual) == record['target_body_sha256'] and
            body == mask(actual, offsets), 'separate RMP specialization')
    for edge in record['fields']:
        at = edge['offset']
        require(actual[at-1] == 0xe8 and
                target.destination(0x3d517e0, at, edge['kind'], edge['addend']+4)[0] == int(edge['target'], 16),
                'message pack callees')
    field = find(row, 0x154)
    require(field['class'] == 'other' and field['to'] == '0x3d517e0' and
            field['compiled']['function'] == '_ZN3rmp6encode4uint10write_uint' and
            field['compiled']['size'] == 788, 'same-link RMP specialization')
    print('0x3d517e0 independent 626-byte write_uint and 8 calls checked, 788 bytes in save link')


def replay(target, rows, old, placed, folder, save):
    primary, writer = rows[1], rows[3]
    if folder:
        alternate, = collect(target, folder, ('scan',))
        scans = scan(target, folder/'scan')
        offsets = [offset_body(target, folder/path, row) for path, row in
                   (('prune', primary), ('scan', alternate))]
        result = {'prune': alternate, 'scanners': scans, 'clock': offsets}
    else:
        result = json.loads(CONTEXT.read_bytes())
        alternate, scans, offsets = result['prune'], result['scanners'], result['clock']
    obj, linked = check(target, placed, old, alternate)
    changed = [a['offset'] for a, b in zip(primary['fields'], alternate['fields'], strict=True)
               if a['class'] != b['class']]
    require(changed == [0xb0, 0x1eb] and find(primary, 0xb0)['class'] == 'code' and
            find(alternate, 0xb0)['class'] == 'other' and find(alternate, 0xb0)['compiled']['size'] == 708 and
            find(primary, 0x1eb)['class'] == 'callees' and find(alternate, 0x1eb)['class'] == 'code',
            'alternate collector and format')
    print('alternate prune 4 CGUs', obj, linked, verify.summary([alternate]))
    check_offsets(target, primary, alternate, offsets)
    messagepack(target, writer)
    scan_check(target, scans, alternate)
    bad = copy.deepcopy(offsets)
    bad[1]['bytes'] = 'ff'+bad[1]['bytes'][2:]
    try:
        check_offsets(target, primary, alternate, bad)
    except ValueError:
        print('damaged clock helper refused')
    else:
        raise ValueError('corrupted context accepted')
    if save:
        CONTEXT.write_text(json.dumps(result, separators=(',', ':'), sort_keys=True)+'\n')
        print('saved', CONTEXT.name, sha(CONTEXT.read_bytes()))
    elif folder:
        prior = json.loads(CONTEXT.read_bytes())
        require(checkpoint.portable([alternate, *scans]) == checkpoint.portable(
                [prior['prune'], *prior['scanners']]), 'alternate records')
        require([dict(r, start=None) for r in offsets] ==
                [dict(r, start=None) for r in prior['clock']], 'alternate clock')
    return alternate
