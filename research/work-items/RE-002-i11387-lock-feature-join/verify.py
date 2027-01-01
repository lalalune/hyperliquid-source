#!/usr/bin/env python3
"""RE-002 #11387: check the feature bounds and the lock join. MIT, offline, Python 3.12 standard library."""
import collections
import copy
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bounds  # noqa: E402

FAIL = []


def check(ok, text):
    print('PASS' if ok else 'FAIL', text)
    if not ok:
        FAIL.append(text)


def rules():
    good = [('0.9.20', '^0.9.17', True), ('0.10.0', '^0.9.17', False), ('0.5.7', '>=0.4.7, <0.6.0', True),
            ('0.6.0', '>=0.4.7, <0.6.0', False), ('0.3.31', '=0.3.31', True), ('0.3.32', '=0.3.31', False),
            ('1.9.0', '1', True), ('2.0.0', '1', False), ('0.2.9', '~0.2.8', True), ('0.3.0', '~0.2.8', False)]
    check(all(bounds.satisfies(v, r) is want for v, r, want in good), f'{len(good)} version requirements')
    check(bounds.single_range('>=0.4.7, <0.6.0') is None and bounds.single_range('^0.9.17') == (0, 9),
          'a requirement over several ranges names no crate')
    cases = [('cfg(windows)', False), ('cfg(unix)', True), ('cfg(tokio_unstable)', None), ('cfg(any())', False),
             ('cfg(all(unix, tokio_unstable))', None), ('cfg(not(target_vendor = "apple"))', True), (None, True)]
    check(all(bounds.cfg(c) is want for c, want in cases), f'{len(cases)} platform conditions')


def neighbours(man):
    """How often does a release lack something that its two neighbours share? (all cached triples, each shared feature)"""
    by = collections.defaultdict(set)
    for k in man:
        m = re.fullmatch(r'(.+?)-(\d+\.\d+[^~]*)', k)
        if m and '-' not in m[2].split('+')[0]:
            by[m[1]].add((bounds.parse(m[2]), m[2]))

    def facts(m, feats):
        got, reqs = bounds.requests(m, feats)
        out = {(f,) for f in got}
        for (package, req), asked in reqs.items():
            c = bounds.single_range(req)
            if c:
                out |= {(package, c), *((package, c, f) for f in asked)}
        return out
    tried = wrong = 0
    for crate, vs in by.items():
        vs = [v for _, v in sorted(vs)]
        for low, mid, high in zip(vs, vs[1:], vs[2:]):
            if bounds.compat(mid) not in (bounds.compat(low), bounds.compat(high)):
                continue
            a, b, c = (man[f'{crate}-{v}'] for v in (low, mid, high))
            for f in [set(), *({x} for x in bounds.declared(a) & bounds.declared(c))]:
                tried += 1
                wrong += not f <= bounds.declared(b) or bool((facts(a, f) & facts(c, f)) - facts(b, f))
    return tried, wrong


def main():
    rules()
    man, _, nodes = bounds.load()
    tried, wrong = neighbours(man)
    check(tried > 15000 and wrong * 200 < tried, f'what two neighbouring releases share, the one between has too: {tried} cases, {wrong} exceptions')
    rows, problems, _ = bounds.rows(man, nodes)
    check(not problems, f'{len(rows)} crates, no requirement or feature contradicts the table: {problems}')

    # Hidden: take the proven feature list away and derive bounds from the other crates and the
    # features read from the binary.
    proven = {k: n['proven'] for k, n in nodes.items() if n['proven'] is not None and man.get(f'{k[0]}-{n["versions"][0]}')}
    forced = wrong = 0
    for k, truth in proven.items():
        low, out, _, _, _, _, _ = bounds.bounds(man, nodes, hide={k})
        wrong += len(low[k] - truth) + len(set(out[k]) & truth)
        forced += len(low[k])
    check(not wrong, f'{len(proven)} proven crates hidden one at a time: {forced} features derived, {wrong} wrong')
    low, out, _, _, _, _, _ = bounds.bounds(man, nodes, use_proven=False)
    wrong = sum(len(low[k] - t) + len(set(out[k]) & t) for k, t in proven.items())
    check(not wrong, f'all {len(proven)} hidden together: {sum(len(low[k]) for k in proven)} features derived, {wrong} wrong')

    # Mutation: a proven list that lacks a feature which another crate asks for must be reported.
    need = [(k, f) for k in proven for f in bounds.bounds(man, nodes, hide={k})[0][k]]
    seen = 0
    for k, f in need:
        changed = copy.deepcopy(nodes)
        changed[k]['proven'].discard(f)
        seen += bool(bounds.bounds(man, changed)[3])
    check(seen == len(need), f'{seen} of {len(need)} removed features reported')

    text = (HERE / 'hl-node-graph.tsv').read_text().splitlines()
    check(len(text) == 1 + len({tuple(l.split('\t')[:2]) for l in text[1:]}), f'{len(text) - 1} third-party lock packages')
    r = subprocess.run([sys.executable, '-B', str(HERE / 'join.py'), '--check'], capture_output=True, text=True)
    print(r.stdout.strip())
    check(r.returncode == 0, 'join.json')
    print(json.dumps(json.loads((HERE / 'join.json').read_text())['summary'], sort_keys=True))
    return bool(FAIL)


if __name__ == '__main__':
    sys.exit(main())
