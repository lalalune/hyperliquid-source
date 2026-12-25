#!/usr/bin/env python3
"""Compare rebuilt unlinked function inputs independently of checkout-specific object identities."""
from collections import Counter
import argparse
import re
from common import ALL, HERE, Path, canonical, json, require, sha, u
from capture import extract


def symbol(s):
    # Cargo crate disambiguators, imported LLVM suffixes and anonymous data names.
    s = re.sub(r'17h[0-9a-f]{16}E', '<hash>E', s)
    s = re.sub(r'\.llvm\.[0-9]+$', '.llvm.<unit>', s)
    return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.<unit>.', s)


def role(r):
    frame = dict(r['frame'])
    frame['cfa'] = u.trimmed(bytes.fromhex(frame['cfa'])).hex()
    # Anonymous section numbers also move. Preserve each equivalence class
    # within this function by assigning an index on first occurrence.
    local, rel = {}, []
    for item in r['relocations']:
        raw = item['symbol']
        name = symbol(raw)
        if name.startswith('anon.<unit>.'):
            index = local.setdefault(raw, len(local))
            name = re.sub(r'^anon\.<unit>\.[0-9]+', 'anon.'+str(index), name)
        rel.append(dict(item, symbol=name))
    return canonical(dict(group=r['group'], symbol=symbol(r['symbol']), length=r['length'],
                          code_sha256=r['code_sha256'], matches=r['matches'], frame=frame, fields=rel))


def control(r):
    return canonical(dict(group=r['group'], symbol=symbol(r['symbol']), length=r['length'],
                          sha256=r['sha256'], rejected_list=r['rejected_list'], differences=r['differences']))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('objects', type=Path, nargs=4)
    args = p.parse_args()
    new = extract(args.objects)
    prior = json.loads((HERE/'objects.json').read_bytes())
    raw = {k:{f:d for f,d in sorted(g.items())} for k,g in prior['objects'].items()}
    total = sum(len(g) for g in raw.values())
    matches = sum(new['objects'].get(g,{}).get(path) == digest
                  for g, files in raw.items() for path, digest in files.items())
    print('Projected object record', sha(canonical(new)))
    print('Unmodified complete ET_REL hashes', matches, '/', total)
    for name, project in [('functions',role),('controls',control)]:
        before, after = [Counter(project(item) for item in source[name]) for source in (prior,new)]
        require(before == after, ('changed code, field, symbol role, or frame', name,
                                  len(before-after), len(after-before)))
        print('PASS', name, sum(after.values()), 'multiset', sha(b''.join(sorted(after.elements()))))
    print('PASS all', len(ALL), 'unlinked bodies and relocation triples, no text differences')


if __name__ == '__main__':
    main()
