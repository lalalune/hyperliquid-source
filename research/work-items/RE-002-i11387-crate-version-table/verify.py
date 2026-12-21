#!/usr/bin/env python3
"""RE-002 #11387: one machine-readable version table for the 131 z_vendor crates of node #115.

MIT. Static and offline; nothing is downloaded or executed.

For every z_vendor/<directory> named by a panic `Location` descriptor in #115 the
table records the crate, the evidence (position count, digest of the sorted
(file, line, column) set, one descriptor and path address), and the releases that
fit, from four sources kept separate:

1. `replayed`: every crate source vendored in this repository (`src/*/vendor/`,
   `src/*/*/vendor/`) is scored with the token-start rule of
   RE-002-node115-data-objects/versions.py, applied to both columns rustc writes
   for a tab-indented line (`published.fits_line`). Tested and fitting releases are listed.
2. `imported`: RE-002-node115-data-objects/crate-releases.json (pinned digest),
   made on another machine with a larger cache. Only its fitting set is known.
3. `label`: a version embedded in the directory name (hashbrown-0.15.2).
   `refinements`: release exclusions proven by a pinned packet (serde bound) or by
   the requirement another row's releases put on the crate (published.json).
4. `published`: published.json, every crates.io release of ten crates scored by
   published.py from checksummed archives.

The final `versions` set is (replayed fits | imported fits | published fits), minus
refinement exclusions, restricted to the label when there is one. `status` is `exact` (one
release), `range` (several) or `unknown` (none fits / never tested). An `exact` row
is exact among the tested releases only; `tested_local` and `positions` show how
strong it is. Build features of #115 are not recovered for any crate.

`--write` regenerates table.json; the default run (this file, verify.py) requires it byte-identical and
runs the corruption controls. `check_lock.py` checks a Cargo.lock against it.
"""
import argparse
import copy
import glob
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA_OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(DATA_OBJECTS))
import published  # noqa: E402
import scan  # noqa: E402
import versions  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
IMPORTED = ('research/work-items/RE-002-node115-data-objects/crate-releases.json',
            '3c6413ba1e84e8955e99dddd603d107cf488df00cfb47dbffe73fc3ac7ae90e5')
SERDE = ('research/work-items/RE-002-i11387-serde-release-bound/records.json',
         'b2106c42cde70df12d159a3df84e66d4b0c4cb9afca331c46b813bdc7f59b3f9')
VERSION_RE = re.compile(r'(.+?)-(\d+\.\d+\.\d+.*)')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def pinned(rel, digest):
    data = (ROOT / rel).read_bytes()
    need(digest is None or sha(data) == digest, f'input digest changed: {rel}')
    return data


def semver_key(v):
    core = re.match(r'(\d+)\.(\d+)\.(\d+)', v)
    return (tuple(int(x) for x in core.groups()) if core else (0, 0, 0), v)


def source_roots():
    """crate -> version -> list of directories holding that release's sources."""
    out = {}
    # Repository copies only, so the replay is the same on every checkout.
    for pat in (str(ROOT / 'src/*/vendor/*'), str(ROOT / 'src/*/*/vendor/*')):
        for d in glob.glob(pat):
            m = VERSION_RE.fullmatch(Path(d).name)
            if m and (Path(d) / 'Cargo.toml').is_file():
                out.setdefault(m[1], {}).setdefault(m[2], []).append(d)
    return out


def origin(path):
    return str(Path(path).relative_to(ROOT))


def outside(requirement, version):
    """Whether a caret requirement (^a.b.c) refuses a version."""
    m = re.fullmatch(r'\^(\d+)\.(\d+)(?:\.(\d+))?', requirement)
    need(m, f'unsupported requirement: {requirement}')
    low = tuple(int(x or 0) for x in m.groups())
    have = semver_key(version)[0]
    fixed = next((i + 1 for i, x in enumerate(low) if x), 3)  # digits a caret holds
    return have < low or have[:fixed] != low[:fixed]


def dependency_exclusions(crate, candidates, rows):
    """Candidates that every possible release of a parent crate refuses.

    A z_vendor directory without a sibling is the only release of its crate, so the
    parent row and this row are in one dependency graph.
    """
    out = {}
    for req in rows:
        if req['crate'] == crate:
            for v in candidates:
                if all(outside(need_, v) for need_ in req['releases'].values()):
                    out.setdefault(v, []).append(req['parent'])
    return out


def derive(imported, serde):
    scores = json.loads((HERE / 'published.json').read_bytes())
    need(scores['target_sha256'] == TARGET, 'published target')
    node = scan.Node()
    need(sha(node.data) == TARGET, 'target digest')
    found = versions.positions(node)
    examples = descriptor_examples(node)
    roots = source_roots()
    serde_excluded = {r['crate']: r['excluded'] for r in serde_exclusions(serde)}
    rows = []
    for name in sorted(found):
        pos = sorted(found[name])
        m = VERSION_RE.fullmatch(name)
        crate, label = (m[1], m[2]) if m else (name, None)
        tested, fits, sources_disagree = {}, set(), []
        for ver, dirs in sorted(roots.get(crate, {}).items()):
            counts = sorted({published.agreeing(published.directory_lines(d), pos, published.fits_line)
                             for d in dirs})
            tested[ver] = {'agreeing': counts[-1], 'sources': sorted(origin(d) for d in dirs)}
            if len(counts) > 1:
                sources_disagree.append(ver)
            if counts[-1] == len(pos):
                fits.add(ver)
        imp = imported['directories'][name]
        need(imp['positions'] == len(pos), f'imported position count differs: {name}')
        imp_fits = set(imp['releases'])
        # A release the import names as fitting that fails here means different sources.
        contradictions = sorted(v for v in imp_fits if v in tested and v not in fits)
        pub = scores['crates'].get(name, {'positions': len(pos), 'releases': {}, 'fits': []})
        need(pub['positions'] == len(pos), f'published position count differs: {name}')
        for ver in set(tested) & set(pub['releases']):
            need(tested[ver]['agreeing'] == pub['releases'][ver]['agreeing'], f'archive and vendored copy differ: {name}')
        need(pub['fits'] == [v for v, x in sorted(pub['releases'].items(), key=lambda kv: semver_key(kv[0]))
                             if x['agreeing'] == len(pos)], f'published fits differ from the scores: {name}')
        candidates = fits | imp_fits | set(pub['fits'])
        refused = dependency_exclusions(name, candidates, scores['requirements'])
        excluded = sorted(set(serde_excluded.get(crate, [])) | set(refused))
        final = candidates - set(excluded) - set(contradictions)
        if label is not None:
            final &= {label}
        final = sorted(final, key=semver_key)
        status = 'exact' if len(final) == 1 else 'range' if final else 'unknown'
        basis = []
        if fits:
            basis.append('replayed_location_fit')
        if imp_fits:
            basis.append('imported_location_fit')
        if pub['fits']:
            basis.append('published_location_fit')
        if label:
            basis.append('directory_label')
        if serde_excluded.get(crate):
            basis.append('refinement_exclusion')
        if refused:
            basis.append('dependency_requirement')
        rows.append({
            'directory': name, 'crate': crate, 'status': status, 'versions': final,
            'evidence': {'positions': len(pos), 'descriptors': examples[name]['count'],
                         'positions_sha256': sha(json.dumps(pos).encode()),
                         'example': examples[name]['example']},
            'replayed': {'tested': {v: tested[v] for v in sorted(tested, key=semver_key)},
                         'fits': sorted(fits, key=semver_key), 'sources_disagree': sources_disagree},
            'imported': {'fits': sorted(imp_fits, key=semver_key), 'status': imp['status'],
                         'failing_sample': dict(sorted(imp['best_other'].items(), key=lambda kv: semver_key(kv[0]))),
                         'contradicted_here': contradictions},
            'published': {'tested': len(pub['releases']), 'fits': pub['fits']},
            'refused_by': {v: refused[v] for v in sorted(refused, key=semver_key)},
            'label': label, 'refinement_excluded': excluded, 'basis': basis,
            'features': 'unrecovered',
            'strength': 'weak' if len(pos) < 4 else 'positions',
        })
    summary = {s: sum(r['status'] == s for r in rows) for s in ('exact', 'range', 'unknown')}
    return {'task': 'RE-002', 'issue': 11387, 'target_sha256': TARGET,
            'rule': 'a release fits when a token starts at every (file, line, column) of the directory\'s '
                    'Location descriptors (RE-002-node115-data-objects/versions.py token_starts), counting a '
                    'tab as one column or as four (published.py fits_line)',
            'inputs': {str((HERE / 'published.json').relative_to(ROOT)): sha((HERE / 'published.json').read_bytes()),
                       IMPORTED[0]: sha(pinned(*IMPORTED)), SERDE[0]: sha(pinned(*SERDE))},
            'summary': summary, 'directories': len(rows), 'rows': rows}


def descriptor_examples(node):
    """Lowest descriptor VA per directory, re-read independently of versions.positions."""
    import partition
    import struct
    part = partition.Partition(node, {'refs': [], 'tables': [], 'funcs': []})
    rel, out = node.relocations(), {}
    lo, hi = part.spans['.data.rel.ro']
    for slot in range(lo, hi - 23, 8):
        if slot in rel and part.location(slot, hi) == 24:
            path_va = rel[slot][2]
            path = node.read(path_va, struct.unpack('<Q', node.read(slot + 8, 8))[0]).decode()
            m = re.search(r'z_vendor/([^/]+)/(.*)', path)
            if m:
                line, col = struct.unpack('<II', node.read(slot + 16, 8))
                e = out.setdefault(m[1], {'count': 0, 'example': None})
                e['count'] += 1
                if e['example'] is None:
                    e['example'] = {'descriptor_va': hex(slot), 'path_va': hex(path_va),
                                    'file': m[2], 'line': line, 'column': col}
    return out


def serde_exclusions(records):
    """Releases the serde bound packet excludes; serde, serde_core and serde_derive are lockstep."""
    data = json.loads(records)
    need(data['target_sha256'] == TARGET, 'serde packet target')
    out = [v for v, f in data['fits']['serde_core'].items() if not f['fits_all']]
    for v in out:  # serde_core X pins serde_derive =X, and serde X pins serde_core =X
        need(data['lockstep_pins'][f'serde_core {v}']['serde_derive'] == '=' + v, 'lockstep pin')
    need(out == ['1.0.230'], 'serde packet exclusions changed')
    return [{'crate': c, 'excluded': out} for c in ('serde', 'serde_core', 'serde_derive')]


def validate(t):
    need(t['target_sha256'] == TARGET, 'table target')
    rows = t['rows']
    need(len(rows) == 131 and len({r['directory'] for r in rows}) == 131, '131-directory universe')
    for r in rows:
        need(r['status'] == {0: 'unknown', 1: 'exact'}.get(len(r['versions']), 'range'), 'status/version count')
        need(r['label'] is None or r['versions'] in ([], [r['label']]), 'label violated: ' + r['directory'])
        need(not set(r['versions']) & set(r['refinement_excluded']), 'excluded release kept')
        need(not set(r['versions']) & set(r['imported']['contradicted_here']), 'contradicted release kept')
        rescored = set(r['replayed']['fits']) | set(r['published']['fits'])
        allowed = rescored | set(r['imported']['fits'])
        need(set(r['versions']) <= allowed, 'release without location fit: ' + r['directory'])
        failed = {v for v, x in r['replayed']['tested'].items() if x['agreeing'] != r['evidence']['positions']}
        # The import counted a tab as one column only, so a fit found here overrides its miss.
        need(not set(r['versions']) & (failed | set(r['imported']['failing_sample']) - rescored),
             'failing release kept')
        for v in r['replayed']['fits']:
            need(r['replayed']['tested'][v]['agreeing'] == r['evidence']['positions'], 'partial fit promoted')
        need(r['features'] == 'unrecovered', 'feature closure overclaim')


def controls(t):
    def row(d, name):
        return next(r for r in d['rows'] if r['directory'] == name)
    mutations = [
        ('drop directory', lambda d: d['rows'].pop()),
        ('wrong target', lambda d: d.update(target_sha256='0' * 64)),
        ('serde 1.0.230 kept', lambda d: row(d, 'serde_core').update(versions=['1.0.228', '1.0.229', '1.0.230'],
                                                                     status='range')),
        ('label override', lambda d: row(d, 'hashbrown-0.15.2').update(versions=['0.15.3'])),
        ('unfit release promoted', lambda d: row(d, 'alloy-consensus').update(versions=['1.7.3'], status='exact')),
        ('release refused by a parent kept', lambda d: row(d, 'alloy-eips').update(versions=['2.1.1'], status='exact')),
        ('feature overclaim', lambda d: d['rows'][0].update(features=['default'])),
        ('replay-failing release kept', lambda d: row(d, 'memchr').update(versions=['2.8.2', '2.8.3'], status='range')),
        ('import-failing release kept', lambda d: row(d, 'keccak-asm').update(versions=['0.1.6', '0.1.9'],
                                                                             status='range')),
    ]
    for label, mutate in mutations:
        d = copy.deepcopy(t)
        mutate(d)
        try:
            validate(d)
        except ValueError:
            print('REJECTED', label)
        else:
            raise ValueError('control accepted: ' + label)
    # Moving every position one column right must stop the fitting release from fitting.
    node = scan.Node()
    pos = sorted(versions.positions(node)['memchr'])
    src = next(d for d in source_roots()['memchr']['2.8.2'])
    need(versions.score(src, pos, {}) == len(pos), 'memchr 2.8.2 control fit')
    shifted = [(f, line, col + 1) for f, line, col in pos]
    need(versions.score(src, shifted, {}) < len(pos), 'shifted positions still fit')
    print('REJECTED memchr 2.8.2 with every column shifted by one')
    # The same for a tab-indented crate, whose rule accepts two columns per line.
    pos = sorted(versions.positions(node)['impl-serde'])
    lines = published.directory_lines(source_roots()['impl-serde']['0.4.0'][0])
    need(published.agreeing(lines, pos, published.fits_line) == len(pos), 'impl-serde 0.4.0 control fit')
    need(published.agreeing(lines, pos, versions.token_starts) < len(pos), 'impl-serde 0.4.0 fits without tabs')
    shifted = [(f, line, col + 1) for f, line, col in pos]
    need(published.agreeing(lines, shifted, published.fits_line) < len(pos), 'shifted tabbed positions still fit')
    print('REJECTED impl-serde 0.4.0 with every column shifted by one')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    imported = json.loads(pinned(*IMPORTED))
    need(imported['target_sha256'] == TARGET, 'imported target')
    t = derive(imported, pinned(*SERDE))
    validate(t)
    controls(t)
    data = (json.dumps(t, indent=1, sort_keys=True) + '\n').encode()
    out = HERE / 'table.json'
    if args.write:
        out.write_bytes(data)
    need(out.read_bytes() == data, 'table drift')
    print('PASS', TARGET, t['summary'], f"{t['directories']}/131 directories", 'TABLE', sha(data))


if __name__ == '__main__':
    main()
