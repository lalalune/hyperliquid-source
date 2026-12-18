"""Search #115 FDEs for actual callees of the 16 additional Action serializers."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-callees-2407270'))
import edges
import grouping
from edges import links, rust, compare, require, digest, encode

edges.BUILDS = ('DEFAULT6', 'INLINE4', 'INLINE7', 'DEFAULT2', 'DEFAULT3')


def inputs():
    options, prior = {}, {}
    for suffix in ('writer-frames-2406120', 'content-25d4cb0'):
        path = HERE.parent / ('RE-005-action-' + suffix)
        options.update({int(a): v for a, v in json.loads((path / 'symbols.json').read_bytes()).items()})
        text = (path / 'placed.bin').read_bytes()
        doc = json.loads((path / 'comparison.json').read_bytes())
        require(doc['target_sha256'] == rust.SHA, 'wrong target')
        for r in doc['records']:
            a, off = r['start'], r['source_offset']
            body = text[off:off+r['end']-a]
            require(a not in prior and digest(body) == r['source_body_sha256'], 'overlap or changed writer')
            prior[a] = r, body, path
    require(len(prior) == 16 and not prior.keys() & rust.reused(links.ARCHIVE), 'cohort')
    edges.ROWS.update({r['start']: r for r in links.ARCHIVE if r['start'] in prior})
    return options, prior


def filter_reserve(image, objects, matches, options, prior):
    # Independent, already placed reserve calls in OTHER writers.
    peers = defaultdict(set)
    for a in (0x2408240, 0x240a700):
        row = edges.ROWS[a]
        require(a not in prior and image.ends[a] == row['end'] and
                compare(links.original(row), image.body(a), row['relocations'])['relocation_qualified'],
                'external reserve witness')
        for f, roles in zip(row['relocations'], links.keys(row, options[a]), strict=True):
            if f['kind'] == 4:
                off = f['offset']
                for role in roles:
                    peers[role].add((a, off, image.operand(a, off)))
    filtered, evidence = {}, {}
    for key, hits in matches.items():
        src = objects['definitions'][key]
        if len(hits) < 2 or 'format_escaped_str_contents' not in src['symbol']:
            filtered[key] = hits
            continue
        calls = [(i, z[1]) for i, (f, z) in enumerate(src['fields']) if f['kind'] == 4]
        require(len(calls) == 4 and len({name for _, name in calls}) == 1, 'reserve call shape')
        symbol = calls[0][1]
        require('do_reserve_and_handle' in symbol, 'wrong nested symbol')
        sites = sorted(peers[src['build'], 4, symbol])
        dests = {a for _, _, a in sites}
        require(len(dests) == 1 and len(sites) >= 2, 'ambiguous reserve')
        filtered[key] = [h for h in hits if all(h['destinations'][i] in dests for i, _ in calls)]
        require(len(filtered[key]) == 1 and len(hits) == 2, 'expected one rejected twin')
        evidence[key] = dict(symbol=symbol, witnesses=sites, selected=filtered[key][0]['start'])
    return filtered, evidence


def literal_peers(image, prior):
    wanted = {tuple(z) for a, (r, _, _) in prior.items()
              for f, z in zip(edges.ROWS[a]['relocations'], edges.ROWS[a]['refers'], strict=True)
              if f in r['relocations'] and z[0] == 'bytes'}
    peers = defaultdict(list)
    reused = rust.reused(links.ARCHIVE)
    for row in links.ARCHIVE:
        a = row['start']
        if not 0x1400000 <= a < 0x2624460 or a in prior or a in reused:
            continue
        for f, z in zip(row['relocations'], row['refers'], strict=True):
            if z[0] != 'bytes' or tuple(z) not in wanted or f['kind'] != 2:
                continue
            require(row['end'] == image.ends[a] and
                    compare(links.original(row), image.body(a), row['relocations'])['relocation_qualified']
                    and rust.refers(image, a, f['offset'], z) is True, 'bad external literal witness')
            peers[z[1]].append((a, f['offset'], image.operand(a, f['offset'])))
    return peers


def measure(options, prior, objects):
    image = rust.Image(rust.NODE.read_bytes())
    require(objects['target_sha256'] == rust.SHA, 'object target')
    matches = edges.search(image, objects)
    viable, reserve = filter_reserve(image, objects, matches, options, prior)
    group, witnesses = grouping.predict(image, objects, prior, viable)
    literals = literal_peers(image, prior)
    possible, sizes = defaultdict(set), defaultdict(set)
    expected = {(a, f['offset']) for a, (r, _, _) in prior.items()
                for f in r['relocations'] if f['kind'] == 4}
    require({(c['start'], c['offset']) for c in objects['calls']} == expected, 'missing site')
    for c in objects['calls']:
        a, off = c['start'], c['offset']
        row = edges.ROWS[a]
        role = next(keys for f, keys in zip(row['relocations'], links.keys(row, options[a]), strict=True)
                    if f['offset'] == off)
        require((c['build'], 4, c['callee']) in role, 'wrong callee')
        for key in c['sources']:
            src = objects['definitions'][key]
            require(src['symbol'] == c['callee'] and src['build'] == c['build'] and
                    (src['file'] == c['file'] or (src['binding'] and
                     src['file'].split('-')[0] == c['file'].split('-')[0])), 'wrong object')
            sizes[a, off].add(len(src['body']) // 2)
            possible[a, off].update(hit['start'] for hit in viable.get(key, []))
    records, buf = [], bytearray()
    for a, (r, source, path) in sorted(prior.items()):
        if not any(f['kind'] == 4 for f in r['relocations']):
            continue
        out, residual, fields = bytearray(source), [], []
        target = image.body(a)
        before = compare(source, target, r['relocations'])
        require(before == r['after'] and before['relocation_qualified'] and image.ends[a] == r['end'],
                'prior mismatch')
        for f in r['relocations']:
            off = f['offset']
            if a == grouping.GROUP and off in group:
                dest = group[off]
                require(f['kind'] in (2, 9) and f['addend'] == -4 and f['width'] == 4 and
                        out[off:off+4] == bytes(4) and image.operand(a, off) == dest and
                        target[off:off+4] != struct.pack('<i', dest - a - off - 3), 'group placement')
                struct.pack_into('<i', out, off, dest - a - off - 4)
                fields.append(dict(offset=off, grouping=True, predicted=dest))
                continue
            if f['kind'] != 4:
                row = edges.ROWS[a]
                kind, value = row['refers'][row['relocations'].index(f)]
                peers = literals.get(value, []) if kind == 'bytes' else []
                dests = {dest for _, _, dest in peers}
                if len(dests) != 1 or len({b for b, _, _ in peers}) < 2:
                    residual.append(f)
                    continue
                require(f['kind'] == 2 and f['addend'] == -4 and f['width'] == 4
                        and out[off:off+4] == bytes(4), 'not PC32')
                dest, = dests
                require(dest == image.operand(a, off) and
                        struct.pack('<i', dest - a - off - 3) != target[off:off+4], 'literal refuted')
                struct.pack_into('<i', out, off, dest - a - off - 4)
                fields.append(dict(offset=off, literal=value, peers=peers, predicted=dest))
                continue
            require(f in edges.ROWS[a]['relocations'] and f['addend'] == -4 and f['width'] == 4 and
                    out[off:off+4] == bytes(4), 'not PLT32')
            candidates = sorted(possible[a, off])
            dest = candidates[0] if len(candidates) == 1 else None
            actual = image.operand(a, off)
            require(actual in image.ends, 'missing callee extent')
            if dest is None:
                residual.append(f)
            else:
                require(dest == actual, 'unique candidate refuted')
                struct.pack_into('<i', out, off, dest - a - off - 4)
                require(struct.pack('<i', dest - a - off - 3) != target[off:off+4], 'shift survived')
            fields.append(dict(offset=off, candidates=candidates, predicted=dest, actual=actual,
                               target_size=image.ends[actual]-actual, object_sizes=sorted(sizes[a, off])))
        after = compare(out, target, residual)
        require(after['relocation_qualified'] and
                not compare(bytes([out[0]^1]) + out[1:], target, residual)['relocation_qualified'], 'text')
        changed = len(residual) < len(r['relocations'])
        records.append(dict(start=a, end=r['end'], fde=r['fde'], prior=path.name, changed=changed,
                            source_offset=len(buf) if changed else None, source_body_sha256=digest(out),
                            target_body_sha256=digest(target), before=before, after=after, fields=fields,
                            relocations=residual))
        if changed:
            buf.extend(out)
    summary = dict(call_sites=len(expected), literals=sum('literal' in f for r in records for f in r['fields']), writers=len(records), changed=sum(r['changed'] for r in records),
                   placed=sum(f['predicted'] is not None for r in records for f in r['fields']),
                   equal_bytes=[sum(r[key]['raw_equal_bytes'] for r in records) for key in ('before','after')])
    return dict(target_sha256=rust.SHA, summary=summary, records=records, matches=matches, reserve=reserve, grouping=witnesses), bytes(buf)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path, nargs=5)
    args = parser.parse_args()
    options, prior = inputs()
    direct = {a: (dict(r, relocations=[f for f in r['relocations'] if f['kind'] == 4]), b, path)
              for a, (r, b, path) in prior.items()}
    objects = (edges.extract(args.objects, options, direct) if args.objects
               else json.loads((HERE / 'objects.json').read_bytes()))
    if args.objects:
        objects['grouping'] = grouping.extract(args.objects)
    doc, buf = measure(options, prior, objects)
    for name, data in [('objects.json', encode(objects)), ('comparison.json', encode(doc)), ('placed.bin', buf)]:
        path = HERE / name
        if args.write:
            require(args.objects, 'expected objects')
            path.write_bytes(data)
        require(path.read_bytes() == data, 'changed ' + name)
        print(name, digest(data))
    print(rust.SHA, doc['summary'])
