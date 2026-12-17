"""Resolve residual Action calls from actual object definitions, keeping alternatives."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-payload-links-24064f0'))
import links
from links import ROWS, compare, digest, encode, require, rust

FIRST = links.HERE
SECOND = HERE.parent / 'RE-005-action-writers-24064f0'
BUILDS = ('DEFAULT24', 'DEFAULT6', 'INLINE16', 'DEFAULT12', 'INLINE4')


def inputs():
    options, prior = defaultdict(list), {}
    for path in (FIRST, SECOND):
        doc = json.loads((path / 'comparison.json').read_bytes())
        require(doc['target_sha256'] == rust.SHA, 'target changed')
        raw = (path / 'placed.bin').read_bytes()
        for a, rows in json.loads((path / 'symbols.json').read_bytes()).items():
            options[int(a)].extend(rows)
        for rec in doc['records']:
            a = rec['start']
            off = rec['source_offset']
            body = raw[off:off + rec['end'] - a]
            require(a not in prior and digest(body) == rec['source_body_sha256'], 'duplicate or wrong source')
            prior[a] = (rec, body, path)
    require(options.keys() == prior.keys() == ROWS.keys() and len(prior) == 75, 'missing writer')
    return options, prior


def extract(dirs, options, prior):
    # Index each link unit separately. Never use a different object's local definition.
    sources, calls = {}, []
    for build, directory in zip(BUILDS, dirs, strict=True):
        require(directory.name == build, 'wrong build order')
        functions, shared = defaultdict(list), {}
        for obj in sorted(directory.glob(rust.TRIPLE + '/release/deps/*.o')):
            raw = obj.read_bytes()
            if raw[:4] != b'\x7fELF':
                continue
            sha = digest(raw)
            table = {s['name']: raw[s['offset']:s['offset'] + s['size']]
                     for s in rust.sections(raw) if s['name'] in ('.strtab', '.symtab')}
            strings = table['.strtab']
            binding = {strings[i:strings.index(b'\0', i)].decode(): info >> 4
                       for i, info, _, section, _, _ in struct.iter_unpack('<IBBHQQ', table['.symtab'])
                       if info & 15 == 2 and section}
            found, data = rust.read_object(obj)
            shared.update(data)
            for name, body, fields in found:
                functions[name].append((obj.name, sha, body, fields, binding[name]))
        for a, (r, _, _) in sorted(prior.items()):
            if not r['relocations']:
                continue
            for cfg, name, names in options[a]:
                if cfg != build:
                    continue
                for file, sha, body, fields, _ in functions[name]:
                    if body != links.original(ROWS[a]) or [f for f, _ in fields] != ROWS[a]['relocations']:
                        continue
                    refs = [shared.get(v, (k, v)) if k == 'symbol' and f['kind'] == 2 else (k, v)
                            for f, (k, v) in fields]
                    if [v for k, v in refs if k == 'symbol'] != names:
                        continue
                    if [[k, rust.short(v) if k == 'symbol' else v] for k, v in refs] != ROWS[a]['refers']:
                        continue
                    for (f, _), (kind, value) in zip(fields, refs, strict=True):
                        if f not in r['relocations'] or kind != 'symbol':
                            continue
                        require(f['kind'] == 4 and f['addend'] == -4, 'expected PLT32')
                        cases = [u for u in functions[value] if u[0] == file]
                        if not cases:
                            cases = [u for u in functions[value] if u[4] and u[0].split('-')[0] == file.split('-')[0]]
                        ids = []
                        for obj, obj_sha, code, rels, bind in cases:
                            resolved = [(x, shared.get(z[1], z) if x['kind'] == 2 and z[0] == 'symbol' else z)
                                        for x, z in rels]
                            item = dict(build=cfg, symbol=value, file=obj, sha256=obj_sha, binding=bind,
                                        body=code.hex(), fields=resolved)
                            key = digest(encode(item))
                            sources[key] = item
                            ids.append(key)
                        calls.append(dict(start=a, offset=f['offset'], build=cfg, file=file, sha256=sha,
                                          caller=name, callee=value, sources=ids))
    return dict(target_sha256=rust.SHA, definitions=sources, calls=calls)


def search(image, objects):
    """Complete lane FDEs only. Exclude the cohort even from the search space."""
    by_length = defaultdict(list)
    for a, end in image.ends.items():
        if 0x1400000 <= a < 0x2624460 and a not in ROWS:
            by_length[end - a].append(a)
    matches = {}
    for key, row in objects['definitions'].items():
        require(key == digest(encode(row)), 'definition changed')
        code = bytes.fromhex(row['body'])
        rels = [f for f, _ in row['fields']]
        require(all(f['width'] == 4 and f['kind'] in (2, 4, 9) and f['addend'] == -4
                    and code[f['offset']:f['offset'] + 4] == bytes(4) for f in rels), 'unexpected relocation')
        hits = []
        for start in by_length[len(code)]:
            target = image.body(start)
            if target[:4] != code[:4] and all(f['offset'] >= 4 for f in rels):
                continue
            result = compare(code, target, rels)
            if not result['relocation_qualified']:
                continue
            if any(rust.refers(image, start, f['offset'], z) is False for f, z in row['fields']):
                continue
            bad = bytearray(code)
            pos = next(i for i in range(len(code)) if all(not 0 <= i-f['offset'] < 4 for f in rels))
            bad[pos] ^= 1
            require(not compare(bad, target, rels)['relocation_qualified'], 'callee mutation')
            hits.append(dict(start=start, end=image.ends[start], target_sha256=digest(target),
                             raw_equal_bytes=result['raw_equal_bytes'], fixed_bytes=result['non_relocation_bytes'],
                             destinations=[image.operand(start, f['offset']) for f in rels]))
        if hits:
            matches[key] = hits
    return matches


def plan(options, objects, matches, read):
    # Each writer is held out separately. Only unplaced ELF inputs supply peers.
    peers, sites, candidates = defaultdict(list), {}, defaultdict(set)
    for a, row in ROWS.items():
        for f, roles in zip(row['relocations'], links.keys(row, options[a]), strict=True):
            off = f['offset']
            sites[a, off] = roles
            for role in roles:
                peers[role].append((a, off))
    for call in objects['calls']:
        site = call['start'], call['offset']
        require((call['build'], 4, call['callee']) in sites[site], 'not the writer symbol')
        for key in call['sources']:
            src = objects['definitions'][key]
            require(src['symbol'] == call['callee'] and src['build'] == call['build']
                    and (src['binding'] or src['file'] == call['file']), 'wrong definition')
            candidates[site].update(hit['start'] for hit in matches.get(key, []))

    def predict(a, f):
        site = a, f['offset']
        addrs = candidates[site]
        evidence = sorted({(b, off) for role in sites[site] for b, off in peers[role] if b != a})
        dests = {read(a, b, off) for b, off in evidence}
        # An unresolved tie is not a match. A symbol needs a full compiled callee.
        choices = addrs & dests if evidence else addrs
        if f['kind'] == 2:
            require(all(role[0] == 'literal' for role in sites[site]), 'not literal')
            choices = dests
        predicted = next(iter(choices)) if len(choices) == 1 and len(dests) <= 1 else None
        return dict(offset=f['offset'], candidates=sorted(addrs), peers=evidence, predicted=predicted)
    return predict


def measure(options, prior, objects):
    require(objects['target_sha256'] == rust.SHA, 'wrong archive')
    image = rust.Image(rust.NODE.read_bytes())
    for a, r in ROWS.items():
        require(image.ends[a] == r['end'] and
                compare(links.original(r), image.body(a), r['relocations'])['relocation_qualified'],
                'writer extent or code mismatch')
        for f, ref in zip(r['relocations'], r['refers'], strict=True):
            require(rust.refers(image, a, f['offset'], ref) is not False, 'writer literal mismatch')
    expected = {(a, f['offset']) for a, (r, _, _) in prior.items()
                for f in r['relocations'] if f['kind'] == 4}
    require({(c['start'], c['offset']) for c in objects['calls']} == expected, 'missing call')
    matches = search(image, objects)

    def read(a, b, off):
        require(b != a, 'self witness')
        return image.operand(b, off)

    predict = plan(options, objects, matches, read)
    records, buf, totals = [], bytearray(), defaultdict(int)
    reused = rust.reused(links.ARCHIVE)
    for a, (r, source, path) in sorted(prior.items()):
        if not r['relocations']:
            continue
        require(image.ends[a] == r['end'] and a not in reused, 'range or reuse')
        plans = [predict(a, f) for f in r['relocations']]
        for p in plans:
            require(all(peer != a for peer, _ in p['peers']), 'held writer read')
        target = image.body(a)
        before = compare(source, target, r['relocations'])
        require(before == r['after'] and before['relocation_qualified'], 'prior comparison')
        out = bytearray(source)
        residual = []
        for f, p in zip(r['relocations'], plans, strict=True):
            off = f['offset']
            p['actual'] = image.operand(a, off)
            require(f in ROWS[a]['relocations'] and f['width'] == 4 and f['addend'] == -4
                    and out[off:off + 4] == bytes(4), 'bad input field')
            if p['predicted'] is None:
                residual.append(f)
                continue
            dest = p['predicted']
            require(dest == p['actual'], 'wrong prediction')
            struct.pack_into('<i', out, off, dest - a - off - 4)
            require(struct.pack('<i', dest + 1 - a - off - 4) != target[off:off + 4], 'shift survived')
            totals['literals' if f['kind'] == 2 else 'calls'] += 1
        after = compare(out, target, residual)
        require(after['relocation_qualified'], 'placed text differs')
        require(not compare(bytes([out[0] ^ 1]) + out[1:], target, residual)['relocation_qualified'],
                'writer mutation')
        totals['remaining'] += len(residual)
        changed = len(residual) < len(plans)
        if changed:
            totals['improved'] += 1
            totals['additional_raw'] += int(after['raw_equal'])
            totals['additional_equal_bytes'] += after['raw_equal_bytes'] - before['raw_equal_bytes']
        records.append(dict(start=a, end=r['end'], fde=r['fde'], prior=path.name, changed=changed,
                            source_offset=len(buf) if changed else None, source_body_sha256=digest(out),
                            target_body_sha256=digest(target), before=before, after=after,
                            fields=plans, relocations=residual))
        if changed:
            buf.extend(out)
    require(len(records) == 30 and sum(len(r['fields']) for r in records) == 59, 'cohort drift')
    totals['distinct_callees'] = len({f['predicted'] for r in records for f in r['fields']
                                     if f['predicted'] and f['candidates']})
    return dict(target_sha256=rust.SHA, summary=dict(totals), records=records, matches=matches), bytes(buf)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', nargs=5, type=Path, metavar=BUILDS)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    options, prior = inputs()
    objects = extract(args.objects, options, prior) if args.objects else json.loads((HERE / 'objects.json').read_bytes())
    doc, buf = measure(options, prior, objects)
    for name, data in [('objects.json', encode(objects)), ('comparison.json', encode(doc)), ('placed.bin', buf)]:
        path = HERE / name
        if args.write:
            require(args.objects, 're-extract from Rust objects first')
            path.write_bytes(data)
        require(path.read_bytes() == data, 'changed ' + name)
        print(name, digest(data))
    print(rust.SHA, doc['summary'])
