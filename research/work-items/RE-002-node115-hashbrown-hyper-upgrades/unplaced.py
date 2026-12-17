"""Compare original Hyper object sections before applying any relocation."""
import argparse
import json

from verify import HERE, ROOT, TARGET, INPUT, SOURCES, PREFIX, CENSUS, digest, require, sections, compare


def measure():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == TARGET, 'node #115')
    text, = [s for s in sections(image) if s['name'] == '.text']
    bias = text['offset'] - text['address']
    for name, expected in INPUT.items():
        require(digest((ROOT / name).read_bytes()) == expected, name)
    original = json.loads((ROOT / CENSUS / 'census.json').read_bytes())
    prior = (ROOT / CENSUS / 'bodies.bin').read_bytes()
    owners = {r['start']: r for r in original['records']}
    folder = ROOT / (PREFIX + 'body-link')
    report = (folder / 'linked-comparison.json').read_bytes()
    require(digest(report) == SOURCES['body'], 'object provenance')
    meta = json.loads(report)
    archive = (folder / 'compiler-code.bin').read_bytes()
    rows = []
    for r in meta['records']:
        if 'component' in r:
            continue
        start = int(r['id'].rsplit('-', 1)[1], 16)
        old = owners[start]
        section = meta['sources'][str(start)]
        off, n = section['offset'], section['length']
        end = start + n
        require(end == old['end'] and n == r['length'], 'extent')
        code = archive[off:off+n]
        require(digest(code) == section['sha256'] == r['unlinked_sha256'], 'object')
        target = image[bias + start:bias + end]
        require(digest(target) == old['target_body_sha256'], 'target')
        prev = prior[old['source_offset']:old['source_offset']+n]
        require(digest(prev) == old['source_body_sha256'], 'prior')
        fields = [dict(offset=f['offset'], kind=f['kind'], addend=f['addend'], width=4)
                  for f in r['fields']]
        require(fields == old['relocations'] and len(fields) == 23, 'field geometry')
        require(all(code[f['offset']:f['offset']+4] == bytes(4) for f in fields), 'unfilled')
        before, after = (compare(body, target, fields) for body in (prev, code))
        require(not before['relocation_qualified'] and after['relocation_qualified']
                and not after['raw_equal'], 'unresolved references')
        require(after['raw_equal_bytes'] - before['raw_equal_bytes'] == 6, 'six literal bytes')
        rows.append(dict(id=old['id'], start=start, end=end, source_offset=off,
                         source_body_sha256=digest(code), target_body_sha256=digest(target),
                         prior_sha256=digest(prev), member=section['member'], symbol=section['name'],
                         relocations=fields, raw_equal_bytes=after['raw_equal_bytes'],
                         literals=after['equal_non_relocation_bytes'],
                         prior_differences=before['non_relocation_difference_offsets']))
    require(len({r['start'] for r in rows}) == len(rows) == 19, '19 distinct bodies')
    return dict(target_sha256=TARGET, compiler_sha256=digest(archive), records=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report = measure()
    data = (json.dumps(report, indent=2) + '\n').encode()
    path = HERE / 'unplaced.json'
    if args.write:
        path.write_bytes(data)
    require(data == path.read_bytes(), 'comparison drift')
    print(TARGET, digest(data))
    print('19 Hyper object bodies, 437 unresolved relocations, 0 complete matches')
    print('Literal bytes', sum(r['literals'] for r in report['records']),
          'raw equal', sum(r['raw_equal_bytes'] for r in report['records']), 'of 13186')
