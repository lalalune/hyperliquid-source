"""RE-005 #3912. Resolve decoder tables from ELF data and links from separate callers."""
import argparse
from collections import Counter, defaultdict
import json
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from extract import HERE, ROOT, archive, compare, digest, encode, original, require, rust

STARTS = json.loads((HERE/'starts.json').read_bytes())
ROWS = {a: r for a, r in archive().items() if a in STARTS}
SUBJECTS = {a: r for a, r in ROWS.items() if rust.own(r['symbol']) and not rust.l1map(r['symbol'])}


def section(image, name):
    s, = [s for s in image.sections if s['name'] == name]
    return s['address'], s['address']+s['size']


def data_sites(image):
    lo, hi = section(image, '.rodata')
    ro = image.at(lo, hi-lo)
    d0, d1 = section(image, '.data.rel.ro')
    slices = defaultdict(list)
    for p, dest in image.pointers.items():
        if d0 <= p <= d1-16 and lo <= dest < hi:
            n, = struct.unpack('<Q', image.at(p+8, 8))
            if 0 < n <= min(1024, hi-dest):
                slices[image.at(dest, n).hex()].append(p)
    # A jump table is a sequence of signed offsets relative to its own base.
    heads = {a+v[0] for a, r in SUBJECTS.items() for k, v in r['refers'] if k == 'table'}
    jumps = defaultdict(list)
    for i, (disp,) in enumerate(struct.iter_unpack('<i', ro)):
        p = lo+4*i
        if p+disp in heads:
            jumps[p+disp].append(p)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for a, r in sorted(SUBJECTS.items()):
        for f, (k, v) in zip(r['relocations'], r['refers'], strict=True):
            if f['kind'] != 2:
                continue
            if k == 'table':
                boundaries = {i.address for i in md.disasm(original(r), 0)}
                # RE-010 records from each offset through the end of a constant.
                # Split off the suffix if another reference uses a new base there.
                size = len(v)
                for g, (other, suffix) in zip(r['relocations'], r['refers'], strict=True):
                    delta = g['addend'] - f['addend']
                    if (other == 'table' and delta > 0 and delta % 4 == 0
                            and [x+delta for x in v[delta//4:]] == suffix):
                        size = min(size, delta//4)
                require(set(v[:size]) <= boundaries, 'table destination is not an instruction')
                opts = [p for p in jumps[a+v[0]] if p+4*len(v) <= hi and
                        image.at(p, 4*len(v)) == b''.join(struct.pack('<i', a+x-p) for x in v)]
            elif k == 'strings':
                opts = [p for p in slices[v[0]] if all(p+16*i in slices[t] for i, t in enumerate(v))]
            elif k == 'bytes' and len(v) >= 8:
                raw = bytes.fromhex(v)
                pos = ro.find(raw)
                opts = [lo+pos] if pos >= 0 and ro.find(raw, pos+1) == -1 else []
            else:
                continue
            if len(opts) == 1:
                item = dict(basis=k, address=opts[0])
                if k == 'table':
                    item.update(targets=v[:size], suffix_bytes=4*(len(v)-size))
                yield (a, f['offset']), item


OBJECTS = [json.loads(p.read_bytes()) for p in sorted(HERE.glob('cgu*.json'))]


def symbol_sites(image, held=None):
    roles, peers = defaultdict(set), defaultdict(set)
    for obj in OBJECTS:
        require(obj['target_sha256'] == rust.SHA, 'wrong archive')
        for a, unit, name, refs in obj['matches']:
            r = ROWS[a]
            require(rust.short(name) == r['symbol'], 'wrong caller')
            fields = {f['offset']: (f, w) for f, w in zip(r['relocations'], r['refers'], strict=True)}
            for off, sym, bind in refs:
                f, what = fields[off]
                require(what == ['symbol', rust.short(sym)] and f['kind'] in (4, 9)
                        and f['addend'] == -4 and bind in (0, 1), 'wrong field')
                key = (obj['units'], '' if bind else unit, f['kind'], sym)
                peers[key].add((a, off, name))
                if a in SUBJECTS and (held is None or held == a):
                    roles[a, off].add((key, name))
    g0, g1 = section(image, '.got')
    plt = [section(image, s['name']) for s in image.sections if s['name'].startswith('.plt')]
    for site, keys in sorted(roles.items()):
        a, off = site
        body = ROWS[a]['source_body_sha256']
        sites = {(b, j) for key, name in keys for b, j, other in peers[key]
                 if b != a and name != other and ROWS[b]['source_body_sha256'] != body}
        if len({ROWS[b]['source_body_sha256'] for b, _ in sites}) < 2:
            continue
        choices = {image.operand(*s) for s in sites}
        if len(choices) != 1:
            continue
        address, = choices
        kind, = {key[2] for key, _ in keys}
        if kind == 9:
            require(g0 <= address <= g1-8 and address % 8 == 0, 'GOT')
        else:
            require(address in image.ends or any(l <= address < h for l, h in plt), 'function')
        yield site, dict(basis='got' if kind == 9 else 'direct', address=address,
                         peers=sorted(sites), relative=image.pointers.get(address))


def run():
    image = rust.Image(rust.NODE.read_bytes())
    require(len(STARTS) == len(ROWS) == 271 and len(SUBJECTS) == 104, 'changed selection')
    for a, r in ROWS.items():
        require(image.ends[a] == r['end'] and
                compare(original(r), image.body(a), r['relocations'])['relocation_qualified']
                and all(rust.refers(image, a, f['offset'], w) is not False
                        for f, w in zip(r['relocations'], r['refers'], strict=True)), 'invalid baseline')
    read = image.at
    low, high = min(SUBJECTS), max(r['end'] for r in SUBJECTS.values())
    def data_only(p, n):
        require(p+n <= low or p >= high, 'data used subject')
        return read(p, n)
    image.at = data_only
    predictions = dict(data_sites(image))
    image.at = read
    predictions.update(symbol_sites(image))
    # Repeat the prediction for each subject while making its own text unreadable.
    read = image.at
    blind = {}
    for a, r in SUBJECTS.items():
        def guard(p, n):
            require(p+n <= a or p >= r['end'], 'read from withheld text')
            return read(p, n)
        image.at = guard
        blind.update(symbol_sites(image, a))
    image.at = read
    require(blind == dict(symbol_sites(image)), 'withheld predictions differ')
    import callees
    helpers = callees.resolve(image, SUBJECTS, OBJECTS, predictions)
    import drops
    config = json.loads((HERE/'drops.json').read_bytes())
    require(config['target_sha256'] == rust.SHA and [c['units'] for c in config['builds']] == [16, 5],
            'drop inputs')
    local = drops.predict(image, SUBJECTS, predictions, config)
    print('local drops', len(local['checks']), 'complete pages, rejected',
          [hex(x) for x in local['rejected']], 'overridden', hex(local['overridden']['address']))
    witnesses, ids = [], {}
    for item in predictions.values():
        if 'peers' in item:
            sites = item.pop('peers')
            key = tuple(sites)
            if key not in ids:
                ids[key] = len(witnesses)
                witnesses.append(sites)
            item['witnesses'] = ids[key]
    print('predictions', Counter(o['basis'] for o in predictions.values()))
    records, out, misses = [], bytearray(), []
    for a, r in sorted(SUBJECTS.items()):
        body, target = original(r), image.body(a)
        code = bytearray(body)
        masks, resolved = [], []
        for f in r['relocations']:
            off = f['offset']
            item = predictions.get((a, off))
            if not item:
                masks.append(f)
                continue
            require(f['width'] == 4 and code[off:off+4] == bytes(4), 'non-placeholder')
            if image.operand(a, off) != item['address']:
                misses.append([a, off, item, image.operand(a, off)])
                masks.append(f)
                continue
            struct.pack_into('<i', code, off, item['address']-a-off-4)
            resolved.append(dict(offset=off, **item))
        if not resolved:
            continue
        before = compare(body, target, r['relocations'])
        after = compare(code, target, masks)
        require(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'], 'link')
        for off in [0] + [x['offset'] for x in resolved]:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not compare(bad, target, masks)['relocation_qualified'], 'corruption')
        records.append(dict(start=a, end=r['end'], before=before, after=after, resolved=resolved,
                            prior_sha256=digest(body), source_offset=len(out), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), relocations=masks))
        out.extend(code)
    stats = dict(count=len(records), raw=sum(r['after']['raw_equal'] for r in records),
                 placed=Counter(x['basis'] for r in records for x in r['resolved']),
                 text=len(out), equal=[sum(r[k]['raw_equal_bytes'] for r in records) for k in ('before','after')],
                 remaining=sum(len(r['relocations']) for r in records), misses=len(misses))
    for a, off, item, true in misses[:15]:
        print('miss', hex(a), off, item['basis'], hex(item['address']), hex(true))
    print(rust.SHA, stats)
    print('raw', [hex(r['start']) for r in records if r['after']['raw_equal']])
    return dict(target_sha256=rust.SHA, summary=stats, misses=misses,
                witnesses=witnesses, helpers=helpers, local=local, records=records), bytes(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    doc, data = run()
    for name, payload in [('comparison.json', encode(doc)), ('placed.bin', data)]:
        if args.write:
            (HERE/name).write_bytes(payload)
        require((HERE/name).read_bytes() == payload, name)
        print(name, digest(payload))
