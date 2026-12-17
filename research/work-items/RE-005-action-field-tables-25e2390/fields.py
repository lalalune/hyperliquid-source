"""RE-005 #3912. Resolve residual writer fields from relocated string slices."""
import argparse
import bisect
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-callees-2407270'))
from edges import compare, digest, encode, links, require, rust
import bindings

VOTE = 0x2411e50
CLOID = 0x25e2880
# Ordered slice runs. The two anchors use only prior, already placed fields.
GROUPS = {
    VOTE: (VOTE, 'yes no abstain'),
    0x2415ec0: (VOTE, 'd default dexAbstraction e disabled i z u unifiedAccount p portfolioMargin'),
    CLOID: (CLOID, 'asset cloid'),
    0x25d4eb0: (CLOID, 'StandaloneOutcome Question QuestionOutcome'),
    0x25e2390: (CLOID, 'cancels f'),
    0x25e2cf0: (CLOID, 'asset isCross leverage'),
    0x25e4490: (CLOID, 'asset isBuy ntli'),
    0x25e5460: (CLOID, 'a asset o oid'),
}
HELD = set(GROUPS) | {0x25d4db0, 0x25d4fb0}
ROWS = {r['start']: r for r in links.ARCHIVE if r['start'] in HELD}


def prior_inputs():
    prior = {}
    for suffix in ('writer-frames-2406120', 'content-25d4cb0', 'nested-245adf0', 'callees-2407270'):
        path = HERE.parent / ('RE-005-action-' + suffix)
        data = (path / 'placed.bin').read_bytes()
        doc = json.loads((path / 'comparison.json').read_bytes())
        require(doc['target_sha256'] == rust.SHA, 'target changed')
        for row in doc['records']:
            a, off = row['start'], row['source_offset']
            if a not in HELD or off is None:
                continue
            body = data[off:off+row['end']-a]
            require(digest(body) == row['source_body_sha256'] and row['end'] == ROWS[a]['end'],
                    'prior writer changed')
            if a in prior:
                require(row['before'] == prior[a][0]['after'], 'prior chain')
            prior[a] = row, body, path
    require(prior.keys() == HELD and not prior.keys() & rust.reused(links.ARCHIVE), 'cohort')
    return prior


def content_names(image, prior):
    # Search only RIP-relative LEA RDX followed by an ECX length and
    # direct call/tail jump. Distinct LEA RSI + EDX enum strings do not qualify.
    text, = [s for s in image.sections if s['name'] == '.text']
    lo = max(0x1400000, text['address'])
    starts = sorted(a for a in image.ends if lo <= a < 0x2624460 and a not in prior)
    code = image.at(lo, 0x2624460-lo)
    token = literal(0x25d4db0, 70)
    length = b'\xb9' + struct.pack('<I', len(token))
    pattern = re.compile(rb'\x48\x8d\x15....(?:\x48\x89\xe7|\x48\x8d\x7c\x24.)?'
                         + re.escape(length) + rb'(?:\x4c\x89\xf6)?[\xe8\xe9]....', re.S)
    peers = []
    for m in pattern.finditer(code):
        pc = lo+m.start()
        start = starts[bisect.bisect_right(starts, pc)-1]
        if pc < start or lo+m.end() > image.ends[start]:
            continue
        addr = image.operand(pc, 3)
        if image.at(addr, len(token)) != token:
            continue
        ops = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(image.body(start), start))
        require(any(op.address == pc and op.mnemonic == 'lea' for op in ops) and
                any(op.address == lo+m.end()-5 and op.mnemonic in ('call','jmp') for op in ops),
                'not instruction boundaries')
        peers.append(dict(start=start, end=image.ends[start], pc=pc, raw=m.group().hex(),
                          address=addr, dest=image.operand(lo+m.end(), -4)))
    token_va, = {p['address'] for p in peers}
    helper, = {p['dest'] for p in peers}
    require(len({p['start'] for p in peers}) == 3 and helper in image.ends, 'token consensus')

    # Anchor the adjacent string with all non-reused UnvalidatedMap references.
    duration = literal(0x25d4fb0, 92)
    label, anchors = b'UnvalidatedMap', []
    reused = rust.reused(links.ARCHIVE)
    for row in links.ARCHIVE:
        a = row['start']
        if not 0x1400000 <= a < 0x2624460 or a in prior or a in reused:
            continue
        for f, z in zip(row['relocations'], row['refers'], strict=True):
            if z != ['bytes', label.hex()]:
                continue
            require(image.ends[a] == row['end'] and f['kind'] == 2 and
                    compare(links.original(row), image.body(a), row['relocations'])['relocation_qualified']
                    and rust.refers(image, a, f['offset'], z) is True, 'map peer')
            anchors.append((a, f['offset'], image.operand(a, f['offset'])))
    require(len({a for a, _, _ in anchors}) == 4, 'map witnesses')
    base, = {v for _, _, v in anchors}
    ro, = [s for s in image.sections if s['name'] == '.rodata']
    candidates = [ro['address']+m.start() for m in re.finditer(duration, image.at(ro['address'], ro['size']))]
    require(len(candidates) == 3 and base+len(label) in candidates, 'duration adjacency')
    return {(0x25d4db0, 70): token_va, (0x25d4fb0, 92): base+len(label)}, dict(
        token=peers, maps=anchors, duration_candidates=candidates)


def literal(a, off):
    row = ROWS[a]
    value, = [v for f, (k, v) in zip(row['relocations'], row['refers'], strict=True)
              if f['offset'] == off and f['kind'] == 2 and k == 'bytes']
    return bytes.fromhex(value)


def predict(image, prior, objects):
    sections = {s['name']: s for s in image.sections}
    rela, data, ro = (sections[k] for k in ('.rela.dyn', '.data.rel.ro', '.rodata'))
    relative = {}
    slices = {}
    for p, typ, addr in struct.iter_unpack('<QQq', image.at(rela['address'], rela['size'])):
        if typ != 8:
            continue
        require(p not in relative, 'duplicate RELATIVE')
        relative[p] = addr
        if not data['address'] <= p <= data['address']+data['size']-16:
            continue
        size, = struct.unpack('<Q', image.at(p+8, 8))
        if 0 < size <= 64 and ro['address'] <= addr <= ro['address']+ro['size']-size:
            slices[p] = image.at(addr, size)
    locations, symbols = bindings.predict(image, objects, prior, relative)
    anchors, tables = {}, {}
    for a, (parent, names) in GROUPS.items():
        labels = names.split()
        candidates = {p: {k: relative[p+16*i] for i, k in enumerate(labels)}
                      for p, first in slices.items() if first == labels[0].encode()
                      and all(slices.get(p+16*i) == k.encode() for i, k in enumerate(labels))}
        require(len(candidates) > 1, 'missing negative control')
        row, body, _ = prior[a]
        known, missing = {}, {}
        for f, (kind, value) in zip(ROWS[a]['relocations'], ROWS[a]['refers'], strict=True):
            if kind != 'bytes':
                continue
            label = bytes.fromhex(value).decode()
            off = f['offset']
            if f in row['relocations']:
                require(label in labels and f['kind'] == 2, 'unknown PC32')
                missing[off] = label
            elif label in labels:
                known[label] = a+off+4+struct.unpack_from('<i', body, off)[0]
        if a == parent:
            require(known, 'no anchor')
            anchor, = [p for p, fields in candidates.items() if known.items() <= fields.items()]
            anchors[a] = anchor
        selected, = [p for p in candidates if p >> 12 == anchors[parent] >> 12]
        require(known.items() <= candidates[selected].items(), 'inconsistent anchor')
        for off, label in missing.items():
            locations[a, off] = candidates[selected][label]
        tables[a] = dict(candidates=candidates, selected=selected, prior=known, fields=missing,
                         anchor=anchors[parent], labels=labels)
    names, evidence = content_names(image, prior)
    locations.update(names)
    return locations, tables, symbols, evidence


def measure(prior, objects):
    image = rust.Image(rust.NODE.read_bytes())
    plans = predict(image, prior, objects)
    text, = [s for s in image.sections if s['name'] == '.text']
    pristine = image.data
    damaged = bytearray(pristine)
    for a in prior:
        i = text['offset']+a-text['address']
        n = image.ends[a]-a
        damaged[i:i+n] = b'\xff' * n
    image.data = bytes(damaged)
    require(plans == predict(image, prior, objects), 'used held text')
    image.data = pristine
    locations, tables, symbols, names = plans
    records, buf = [], bytearray()
    for a, (row, source, path) in sorted(prior.items()):
        target = image.body(a)
        before = compare(source, target, row['relocations'])
        require(before == row['after'] and row['end'] == image.ends[a] and
                digest(target) == row['target_body_sha256'], 'extent or source')
        out, fields, pending = bytearray(source), [], []
        for f in row['relocations']:
            off = f['offset']
            require(f in ROWS[a]['relocations'] and f['addend'] == -4 and f['width'] == 4
                    and source[off:off+4] == bytes(4), 'not a compiler field')
            if (a, off) not in locations:
                pending.append(f)
                continue
            dest = locations.pop((a, off))
            require(image.operand(a, off) == dest, 'refuted')
            struct.pack_into('<i', out, off, dest-a-off-4)
            fields.append(dict(**f, predicted=dest, encoded=out[off:off+4].hex()))
        after = compare(out, target, pending)
        require(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
                'no improvement')
        for off in [0] + [f['offset'] for f in fields]:
            bad = bytearray(out)
            bad[off] ^= 1
            require(not compare(bad, target, pending)['relocation_qualified'], 'mutation survived')
        records.append(dict(start=a, end=row['end'], fde=row['fde'], prior=path.name, changed=True,
                            source_offset=len(buf), source_body_sha256=digest(out),
                            target_body_sha256=digest(target), before=before, after=after, fields=fields,
                            relocations=pending))
        buf.extend(out)
    require(not locations and [(r['start'], f['offset']) for r in records
                               for f in r['relocations']] == [(0x25e4490, 407)], 'coverage')
    summary = dict(text=len(buf), placed=sum(len(r['fields']) for r in records),
                   raw=sum(r['after']['raw_equal'] for r in records),
                   equal=[sum(r[k]['raw_equal_bytes'] for r in records) for k in ('before','after')])
    return dict(target_sha256=rust.SHA, records=records, tables=tables, bindings=symbols, names=names,
                summary=summary), bytes(buf)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    prior = prior_inputs()
    objects = bindings.extract(args.objects) if args.objects else json.loads((HERE/'objects.json').read_bytes())
    doc, buf = measure(prior, objects)
    for name, body in [('objects.json', encode(objects)), ('comparison.json', encode(doc)), ('placed.bin', buf)]:
        path = HERE / name
        if args.write:
            require(args.objects, 'need compiled objects')
            path.write_bytes(body)
        require(path.read_bytes() == body, 'drift in ' + name)
        print(name, digest(body))
    for r in doc['records']:
        print(hex(r['start']), hex(r['end']), r['before']['raw_equal_bytes'], r['after']['raw_equal_bytes'],
              [(f['offset'], hex(f['predicted'])) for f in r['fields']])
    print(rust.SHA, doc['summary'])
