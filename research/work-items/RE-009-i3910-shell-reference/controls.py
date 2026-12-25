"""Recheck negative links: each has all four matching root templates and a failing referent."""
from copy import deepcopy
import json
from pathlib import Path
import sys

from review import canonical, check, digest, refs, require

HERE = Path(__file__).resolve().parent
COUNTS = {'units16': 1, 'inline-drop': 12, 'collect': 1, 'no-lookup': 1}


def compact(rows, folder):
    result = {}
    for profile, count in COUNTS.items():
        data = (folder / ('negative-' + profile + '-results') / 'records.json').read_bytes()
        negative = json.loads(data)
        changes = []
        for r, bad in zip(rows, negative, strict=True):
            for i, (f, b) in enumerate(zip(r['fields'], bad['fields'], strict=True)):
                if f != b:
                    require((f['class'], b['class']) == ('code', 'other'), 'unexpected regression')
                    changes.append([r['start'], i, b])
        require(len(changes) == count, profile)
        result[profile] = dict(changes=changes, records_sha256=digest(canonical(negative)))
    return result


def replay(rows, target, cases):
    require(set(cases) == set(COUNTS), 'control profiles')
    for profile, count in COUNTS.items():
        case = cases[profile]
        require(len(case['changes']) == count, profile)
        negative = deepcopy(rows)
        for root, index, field in case['changes']:
            row, = (r for r in negative if r['start'] == root)
            row['fields'][index] = deepcopy(field)
        require(digest(canonical(negative)) == case['records_sha256'], 'complete negative rows')
        for row in negative:
            check(target, row)
        for root, index, _ in case['changes']:
            row, = (r for r in negative if r['start'] == root)
            f = row['fields'][index]
            require(f['class'] == 'other', profile)
            f['class'] = 'code'
            try:
                check(target, row)
            except (ValueError, SystemExit, AssertionError):
                f['class'] = 'other'
            else:
                raise ValueError('wrong callee accepted')
        print(profile, count, 'rejected code promotions')


if __name__ == '__main__':
    data = json.loads((HERE / 'records.json').read_bytes())
    result = compact(data, Path(sys.argv[1]))
    replay(data, refs.Target(), result)
    Path(sys.argv[2]).write_bytes(canonical(result) + b'\n')
