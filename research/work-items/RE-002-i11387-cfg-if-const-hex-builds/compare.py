#!/usr/bin/env python3
"""RE-002 #11387: which functions of node #115 does hl-node reproduce with other releases of cfg-if and const-hex? MIT, offline.

  compare.py record NAME=BINARY ...   first NAME is the reference; writes builds.json
  compare.py verify                   checks every listed body against the pinned binary

A body is the digest of a function's code with call targets and RIP displacements masked (objects.py of
RE-002-i11391-object-order). It counts when a function of #115 of 32 bytes or more has the same digest.
"""
import collections
import hashlib
import json
from multiprocessing import get_context
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-002-i11391-object-order'))
import objects as O  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MIN = 32


def digest(item):
    a, z = item
    ta, to = TEXT
    return a, z, O.body(DATA[a - ta + to:a - ta + to + z], a)


def bodies(data):
    global DATA, TEXT
    DATA, TEXT = data, O.C.sections(data)['.text'][1:3]
    with get_context('fork').Pool(4) as pool:   # the workers read the globals; Python 3.14 no longer forks by default
        return pool.map(digest, [f for f in O.functions(data) if f[1] >= MIN], chunksize=500)


def target():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET:
        raise SystemExit('wrong target')
    at = collections.defaultdict(list)
    for a, z, h in bodies(data):
        at[h].append((a, z))
    return at


def record(args):
    at, builds = target(), {}
    for name, path in (x.split('=', 1) for x in args):
        names = {}
        for line in subprocess.run(['nm', '--defined-only', path], check=True, capture_output=True, text=True).stdout.splitlines():
            a, t, s = line.split(maxsplit=2)
            if t in 'tTwW':
                names[int(a, 16)] = re.sub(r'17h[0-9a-f]{16}E$', '', s)
        data = Path(path).read_bytes()
        got = bodies(data)
        builds[name] = hashlib.sha256(data).hexdigest(), got, names
    base, doc = next(iter(builds)), {}
    have = {n: {h: (z, names.get(a, '')) for a, z, h in got if h in at} for n, (_, got, names) in builds.items()}
    for n, (sha, got, _) in builds.items():
        hit = [z for _, z, h in got if h in at]
        row = doc[n] = {'sha256': sha, 'functions': len(got), 'matching': len(hit), 'matching_bytes': sum(hit), 'distinct_bodies': len(have[n])}
        for key, x, y in (('lost', base, n), ('gained', n, base)):
            row[key] = [{'body': h, 'size': have[x][h][0], 'symbol': have[x][h][1], 'first_in_115': hex(at[h][0][0]), 'count_in_115': len(at[h])}
                        for h in sorted(have[x].keys() - have[y].keys())]
    (HERE / 'builds.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")


def verify():
    at, doc = target(), json.loads((HERE / 'builds.json').read_text(encoding="utf-8"))

    def wrong(d):
        return [r['symbol'] for b in d.values() for r in b['lost'] + b['gained']
                if (int(r['first_in_115'], 16), r['size']) != at.get(r['body'], [None])[0] or len(at[r['body']]) != r['count_in_115']]
    for n, b in doc.items():
        print(f"{n:22s} {b['matching']} of {b['functions']} functions match, {b['distinct_bodies']} distinct bodies, "
              f"lost {len(b['lost'])}, gained {len(b['gained'])}")
    base = next(iter(doc.values()))
    ok = not wrong(doc) and all(b['distinct_bodies'] == base['distinct_bodies'] - len(b['lost']) + len(b['gained']) for b in doc.values())
    bad = json.loads(json.dumps(doc))
    row = next(b['gained'][0] for b in bad.values() if b['gained'])
    row['first_in_115'] = hex(int(row['first_in_115'], 16) + 16)
    print('control: a moved address is refused:', len(wrong(bad)) == 1)
    ok &= len(wrong(bad)) == 1
    print('OK' if ok else 'FAILED')
    sys.exit(not ok)


if __name__ == '__main__':
    record(sys.argv[2:]) if sys.argv[1:2] == ['record'] else verify()
