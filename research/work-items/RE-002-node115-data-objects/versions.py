#!/usr/bin/env python3
"""Compare the panic locations of node #115 under z_vendor with the crates.io sources in the local cargo cache.

A position agrees when the line exists and a token starts at the column. A version is named only when all positions agree.
Writes versions.tsv and crate-releases.json. The cache is read, nothing is downloaded.
"""
import collections
import glob
import json
import os
from pathlib import Path
import re
import struct

import partition
import scan

HERE = Path(__file__).resolve().parent


def word(char):
    return char.isalnum() or char == '_'


def token_starts(line, column):
    char = line[column - 1:column]
    if not char or char.isspace() or char in '}])/;,':
        return False
    return not (column > 1 and word(char) and word(line[column - 2]))


def positions(node):
    part = partition.Partition(node, {'refs': [], 'tables': [], 'funcs': []})
    rel, out = node.relocations(), collections.defaultdict(set)
    lo, hi = part.spans['.data.rel.ro']
    for slot in range(lo, hi - 23, 8):
        if slot in rel and part.location(slot, hi) == 24:
            path = node.read(rel[slot][2], struct.unpack('<Q', node.read(slot + 8, 8))[0]).decode()
            match = re.search(r'z_vendor/([^/]+)/(.*)', path)
            if match:
                out[match[1]].add((match[2], *struct.unpack('<II', node.read(slot + 16, 8))))
    return out


def score(root, rows, cache):
    good = 0
    for name, line, column in rows:
        path = os.path.join(root, name)
        if path not in cache:
            try:
                cache[path] = Path(path).read_text(encoding='utf8').split('\n')
            except OSError:
                cache[path] = []
        lines = cache[path]
        good += line <= len(lines) and token_starts(lines[line - 1], column)
    return good


def main():
    registries = sorted(glob.glob(os.path.expanduser('~/.cargo/registry/src/*/')))
    full = partial = absent = 0
    table = {}
    with (HERE / 'versions.tsv').open('w') as handle:
        handle.write('directory\tpositions\tversions_with_all\tother_versions_agreeing\n')
        for name, rows in sorted(positions(scan.Node()).items()):
            versioned = re.fullmatch(r'(.+?)-(\d+\.\d+.*)', name)
            crate, found = versioned[1] if versioned else name, {}
            for registry in registries:
                for root in sorted(glob.glob(f'{registry}{crate}-[0-9]*')):
                    found[Path(root).name[len(crate) + 1:]] = score(root, rows, {})
            every = sorted(v for v, good in found.items() if good == len(rows))
            rest = sorted((-good, v) for v, good in found.items() if good != len(rows))[:3]
            full, partial, absent = full + bool(every), partial + bool(found and not every), absent + (not found)
            table[name] = {'crate': crate, 'positions': len(rows),
                           'status': 'exact' if len(every) == 1 else 'range' if every else 'no cached release fits',
                           'releases': every, 'best_other': {v: -good for good, v in rest}}
            handle.write(f"{name}\t{len(rows)}\t{' '.join(every) or '-'}\t{' '.join(f'{v}:{-good}' for good, v in rest) or '-'}\n")
    (HERE / 'crate-releases.json').write_text(json.dumps({
        'target_sha256': scan.SHA256,
        'evidence': 'panic Location records under z_vendor/<directory>; a release fits when a token starts at every '
                    '(file, line, column); only releases in the local cargo cache were tried',
        'directories': table}, indent=1, sort_keys=True) + '\n')
    print({'directories with a version that has all positions': full, 'cached versions miss positions': partial, 'not cached': absent})


if __name__ == '__main__':
    main()
