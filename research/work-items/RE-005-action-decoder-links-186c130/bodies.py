"""Replay the complete compiler selection, including non-unique object matches."""
from collections import defaultdict
import json
from pathlib import Path
import sys

from extract import HERE, archive, digest, encode, original, require, rust


def sources(directories):
    rows = archive()
    index = defaultdict(list)
    for a in json.loads((HERE/'starts.json').read_bytes()):
        r = rows[a]
        index[r['symbol'], original(r)].append(a)
    found = defaultdict(list)
    for directory in directories:
        n = int(directory.name)
        for name, body, fields in rust.read_objects(directory/rust.TRIPLE/'release/deps'):
            for a in index.get((rust.short(name), body), ()):
                refs = [[k, rust.short(v) if k == 'symbol' else v] for _, (k, v) in fields]
                if refs == rows[a]['refers'] and [f for f, _ in fields] == rows[a]['relocations']:
                    found[a].append(n)
    return sorted((a, sorted(set(ns))) for a, ns in found.items())


if __name__ == '__main__':
    matches = sources([Path(d) for d in sys.argv[1:]])
    print(rust.SHA, 'complete body and relocation matches', len(matches), digest(encode(matches)))
    require(len(matches) == 271, 'incomplete reproduction')
