#!/usr/bin/env python3
"""Separate the effects of hashbrown inlining and its allocator interface."""
import argparse
import json
from pathlib import Path

from verify import Build, CASES, HERE, SHA, Target, digest, measure, require

PRIOR = Path('research/work-items/RE-007-node115-i3920-pair-a/book.rs')
PRIOR_SHA = 'ae628e2dcf280921e5a6841cf1c7bac328eb5f622eeb0e4d11d5601e7670cada'


def describe(build, name):
    obj, sec = build.funcs[name]
    code = obj.section(sec)
    relocations = [dict(offset=p, kind=k, symbol=obj.symbol(n), addend=a)
                   for p, (k, n, a) in sorted(obj.relocations(sec).items())]
    return dict(symbol=name, size=len(code), source_hex=code.hex(), source_sha256=digest(code),
                relocations=relocations)


def trial(root, target, reference):
    variants = {}
    for case, size in (('original', 154), ('allocator', 154), ('inline', 179), ('both', 180)):
        build = Build(root/case)
        known = {ctor: 'book' for ctor, *_ in CASES.values()}
        for ctor, *_ in CASES.values():
            row = measure(build, target, ctor, known, False)
            require(row['source_hex'] == reference[ctor]['source_hex'], 'constructor drift')
        require(known[0x38eea60] == known[0x242cc40] and known[0x38ed080] == known[0x242d670],
                'distinct cleanup symbols in historical probe')
        index = describe(build, known[0x38eea60])
        pair = describe(build, known[0x38ed080])
        require(index['size'] == size and pair['size'] == 254, 'unexpected feature interaction')
        # Compare unplaced code and RELA shapes. The prior child symbols are
        # recorded separately, with no assumption about their implementations.
        def same_source(info, addr):
            other = reference[addr]
            keys = ('offset', 'kind', 'addend')
            require(info['source_hex'] == other['source_hex'] and
                    [[f[k] for k in keys] for f in info['relocations']] ==
                    [[f[k] for k in keys] for f in other['relocations']], 'different code or fields')
        same_source(pair, 0x3f20150)
        for addr in (0x38eea60, 0x242cc40):
            if case == 'both':
                same_source(index, addr)
                result = measure(build, target, addr, known, False)
                require(result['metrics'] == reference[addr]['metrics'], 'different index comparison')
            else:
                require(size != len(target.code(addr)), 'negative index extent')
        for addr in (0x38ed080, 0x242d670):
            require(pair['size'] != len(target.code(addr)), 'negative pair extent')
        variants[case] = dict(index=index, pair=pair)
    require(variants['original']['index']['source_hex'] == variants['allocator']['index']['source_hex'],
            'allocator-only control')
    return variants


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct build directories')
    require(digest(PRIOR.read_bytes()) == PRIOR_SHA, 'wrong historical probe')
    data = (HERE/'records.json').read_bytes()
    rows = json.loads(data)
    require(rows['target_sha256'] == SHA, 'wrong records')
    reference = {r['start']: r for k in ('perp', 'spot', 'append') for r in rows[k]['rows']}
    image = Target()
    result = trial(args.first, image, reference)
    require(result == trial(args.second, image, reference), 'feature replay drift')
    for label, item in result.items():
        print(label, 'index', item['index']['size'], 'pair', item['pair']['size'])
    print('Both-feature index matches both 180-byte targets. Every 254-byte array matches the'
          ' unplaced code and relocation shape of the full-book cleanup only.')
    result = dict(target_sha256=SHA, prior_source_sha256=PRIOR_SHA,
                  records_sha256=digest(data), variants=result)
    report = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    out = HERE/'features.json'
    if args.write:
        out.write_bytes(report)
    require(out.read_bytes() == report, 'saved control records differ')
    print(out.name, digest(report))
