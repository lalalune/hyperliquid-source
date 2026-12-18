"""Check all 91 FDEs against the dispatcher placements as diagnostics only."""
import argparse
import json
import struct

from fields import HERE, compare, digest, encode, links, require, rust
from byte_progress import unique_object

ROOT = links.ROOT
REL = HERE.relative_to(ROOT).as_posix()
DISPATCH = HERE.parent / 'RE-005-i3912-action-payload-links'
DATA = HERE.parent / 'RE-005-i3912-action-payload-data'
STAGES = ('payload-links-24064f0', 'writers-24064f0', 'writer-frames-2406120', 'content-25d4cb0',
          'callees-2407270', 'nested-245adf0', 'field-tables-25e2390')


def load(path, name):
    doc = json.loads((path / 'comparison.json').read_bytes(), object_pairs_hook=unique_object)
    require(doc['target_sha256'] == rust.SHA, 'target digest')
    blob = (path / name).read_bytes()
    if name.endswith('.hex'):
        blob = bytes.fromhex(blob.decode())
    for i, r in enumerate(doc['records']):
        off = r['source_offset']
        if off is None:
            continue
        body = blob[off:off+r['end']-r['start']]
        require(digest(body) == r['source_body_sha256'], 'source digest')
        yield r['start'], (i, r, body)


def combine():
    image = rust.Image(rust.NODE.read_bytes())
    dispatch = dict(load(DISPATCH, 'placed.hex'))
    data = dict(load(DATA, 'placed.hex'))
    rows = {r['start']: r for r in links.ARCHIVE}
    lane, chain = {}, {}
    for suffix in STAGES:
        for a, (i, rec, body) in load(HERE.parent / ('RE-005-action-' + suffix), 'placed.bin'):
            if a in lane:
                require(lane[a][0]['after'] == rec['before'], 'out of order')
            lane[a] = rec, body
            chain.setdefault(a, []).append([suffix, i])
    require(len(lane) == 91 and len(lane.keys() & dispatch.keys()) == 79 and
            not lane.keys() & rust.reused(links.ARCHIVE), 'cohort drift')
    out, records = bytearray(), []
    for a, (last, linked) in sorted(lane.items()):
        row, target = rows[a], image.body(a)
        original = links.original(row)
        pos, old, prior = dispatch.get(a, (None, row, original))
        require(image.ends[a] == row['end'] == last['end'] == old['end'] and
                compare(linked, target, last['relocations']) == last['after'], 'extent or placement')
        before = compare(prior, target, old['relocations'])
        require(before['relocation_qualified'] and (pos is None or
                (old['prior_sha256'] == digest(original) and old['after'] == before)), 'prior mismatch')
        data_index = None
        if a in data:
            data_index, newer, replacement = data[a]
            require(newer['prior_record'] == pos and newer['prior_sha256'] == digest(prior)
                    and newer['before'] == before and newer['end'] == row['end'], 'broken dispatcher chain')
            require(all(f in old['relocations'] for f in newer['relocations']), 'new mask')
            reset = bytearray(replacement)
            for f in old['relocations']:
                struct.pack_into('<i', reset, f['offset'], 0)
            require(reset == prior, 'changed fixed byte')
            old, prior = newer, replacement
            before = compare(prior, target, old['relocations'])
            require(before == old['after'] and before['relocation_qualified'], 'changed data prediction')
        code = bytearray(original)
        masks, shared, added, retained = [], [], [], []
        for f in row['relocations']:
            off = f['offset']
            require(f['width'] == 4 and f['addend'] == -4 and original[off:off+4] == bytes(4), 'field')
            choices = []
            for r, b in ((old, prior), (last, linked)):
                if f not in r['relocations']:
                    choices.append(a+off+4+struct.unpack_from('<i', b, off)[0])
            if not choices:
                masks.append(f)
                continue
            dest, = set(choices)
            group = shared if len(choices) == 2 else added if f in old['relocations'] else retained
            group.append(off)
            struct.pack_into('<i', code, off, dest-a-off-4)
        for r, b in ((old, prior), (last, linked)):
            reverse = bytearray(code)
            for f in r['relocations']:
                require(f in row['relocations'], 'mask outside compiler fields')
                struct.pack_into('<i', reverse, f['offset'], 0)
            require(reverse == b, 'cannot recover input')
        after = compare(code, target, masks)
        require(after['relocation_qualified'] and after['raw_equal_bytes'] >= before['raw_equal_bytes'],
                'regressed placement')
        for off in [0] + added + retained:
            bad = bytearray(code)
            bad[off] ^= 1
            require(not compare(bad, target, masks)['relocation_qualified'], 'mutation')
        records.append(dict(start=a, end=row['end'], fde=last['fde'], lane=chain[a], dispatcher=pos, data=data_index,
                            prior_sha256=digest(prior), source_offset=len(out), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), before=before, after=after, relocations=masks,
                            shared=shared, added=added, retained=retained))
        out.extend(code)
    summary = {k: sum(len(r[k]) for r in records) for k in ('shared','retained','added','relocations')}
    summary.update(text=len(out), raw=sum(r['after']['raw_equal'] for r in records),
                   equal=[sum(r[k]['raw_equal_bytes'] for r in records) for k in ('before','after')])
    summary.update(data_rows=sum(r['data'] is not None for r in records),
                   improvements=sum(bool(r['added']) for r in records))
    require((summary['data_rows'], summary['improvements'], summary['added']) == (78, 73, 401),
            'changed overlap')
    return dict(target_sha256=rust.SHA, summary=summary, records=records), bytes(out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    doc, buf = combine()
    for name, data in [('combined.json', encode(doc)), ('combined.bin', buf)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, digest(data))
    print(rust.SHA, doc['summary'])
