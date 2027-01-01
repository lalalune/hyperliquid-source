#!/usr/bin/env python3
"""RE-002 #11387: which cargo features do the cfg gates around code and strings of node #115 prove? MIT, offline.

observe.py --check             re-derive every row of witnesses.json from the pinned binary and the recorded cfg gates
observe.py --record DIR...     search the package sources below DIR (cargo registry src, vendor directories) again
"""
import collections
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path[:0] = [str(ITEMS / 'RE-002-node115-data-objects'), str(HERE)]
import gates  # noqa: E402
import scan  # noqa: E402
import versions  # noqa: E402

SHORTEST = 10
# Neither the source of these forks nor of the reth crates is on the project machines, so a string of their public base
# or of the code they share with alloy-evm does not say which of the two brought it.
SHARED_WITH_FORK = {'hyper': 'hyper-fork', 'alloy-evm': 'reth-rpc-eth-types'}


def rows():
    return json.loads((ITEMS / 'RE-002-i11387-lock-feature-join/join.json').read_text())['node_rows']


def packages(dirs):
    out = {}
    for d in dirs:
        for p in sorted(Path(d).expanduser().glob('*')):
            m = re.fullmatch(r'(.+?)-(\d+\.\d+.*)', p.name)
            if m and (p / 'Cargo.toml').is_file():
                out.setdefault((m[1], m[2]), p)
    return out


def order(v):
    return [int(x) for x in re.findall(r'\d+', v.split('+')[0])[:3]]


def candidates(row, found):
    """Source trees to read: every candidate release that is there, or the nearest release on each side of them."""
    here = [v for v in row['versions'] if (row['crate'], v) in found]
    if here:
        return here, False
    have = sorted((v for c, v in found if c == row['crate']), key=order)
    low = [v for v in have if order(v) < order(row['versions'][0])]
    high = [v for v in have if order(v) > order(row['versions'][-1])]
    same = [v for v in (low[-1:] + high[:1]) if order(v)[0] == order(row['versions'][0])[0]]
    return (same, True) if len(same) == 2 else ([], False)


def closure(records):
    """Repeat decide() over [(key, conds)] until no further feature follows. {(feature, state): [key]}"""
    seen, known, more = {}, {}, True
    while more:
        got = collections.defaultdict(list)
        for key, conds in records:
            for f, s in gates.decide(conds, known).items():
                got[f, s].append(key)
        for fs, keys in got.items():
            seen.setdefault(fs, keys)
        more = {f: s for f, s in got if f not in known}
        known.update(more)
    return seen


def from_locations(row, places, gated):
    """[((file, line, column), conds)] and the places that no token of the source matches."""
    out, missed = [], []
    for place in sorted(places):
        conds = gates.at(gated, *place)
        if conds is None:
            missed.append(place)
        elif any(gates.names(c) for c in conds):
            out.append((place, conds))
    return out, missed


def literals(gated):
    """{text: (conds, file, line, kind)} of the literals and long type names that only occur under a feature gate."""
    free, seen, every = set(), {}, {}
    for name, (tok, own) in gated.items():
        for i, (t, line, _, kind, _) in enumerate(tok):
            if kind == 'str' and t[0] == '"':
                parts = [p for p in re.split(r'\{[^}]*\}|\\.', re.sub(r'\\\n\s*', '', t[1:-1])) if len(p) >= SHORTEST]
            elif kind == 'id' and len(t) >= SHORTEST and t[0].isupper():  # a type or variant, as Debug prints it
                parts = [t]
            else:
                continue
            conds = [c for a, b, c in own if a <= i <= b]
            if any(gates.value(c, {}) is False for c in conds):
                continue
            conds = [c for c in conds if gates.names(c)]
            for p in [re.sub(r'\\.', '', t)]:  # the whole token, for the test below
                every.setdefault(p, []).append(set(gates.decide(conds, {}).items()))
            for p in parts:
                if gates.decide(conds, {}):
                    seen.setdefault(p, []).append((conds, name, line, kind))
                else:
                    free.add(p)
    # several places: only what all of them ask for
    out = {}
    for p, w in seen.items():
        if p not in free:
            common = set.intersection(*[set(gates.decide(c, {}).items()) for c, *_ in w])
            # `FileAppender` says nothing if the binary has `RollingFileAppender`: every longer token has to agree
            for q, facts in every.items():
                if common and p in q and p != q:
                    common = common.intersection(*facts)
            if common:
                out[p] = w[0], common
    return out


def blobs(found):
    text = collections.defaultdict(list)
    for (crate, _), root in found.items():
        for p in sorted(root.rglob('*')):
            if p.suffix in ('.rs', '.c', '.h', '.cc', '.cpp') and p.is_file():
                text[crate].append(p.read_bytes())
    sysroot = subprocess.run(['rustc', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout.strip()
    for p in sorted(Path(sysroot).glob('lib/rustlib/x86_64-unknown-linux-gnu/lib/*.rlib')):
        text['std'].append(p.read_bytes())
    return {k: b'\n'.join(v) for k, v in text.items()}


def cargo_features(root):
    """{(feature, state)} that a gate can prove. A build script can turn on `feature = ".."` too, as blst does with std."""
    doc = tomllib.loads((root / 'Cargo.toml').read_text())
    tables = [doc, *doc.get('target', {}).values()]
    optional = {n for t in tables for n, d in t.get('dependencies', {}).items() if isinstance(d, dict) and d.get('optional')}
    script = root / 'build.rs'
    made = set(re.findall(r'rustc-cfg=feature=\\?"([\w-]+)', script.read_text())) if script.is_file() else set()
    names = set(doc.get('features', {})) | optional
    return {(f, True) for f in names - made} | {(f, False) for f in names}


def tuples(x):
    return tuple(tuples(y) for y in x) if isinstance(x, list) else x


def record(dirs):
    node = scan.Node()
    places, image, found = versions.positions(node), node.data, packages(dirs)
    paths = b'\n'.join(sorted({m[0] for m in re.finditer(rb'z_(?:vendor|forks)/[ -~]+?\.rs', image)}))
    source = blobs(found)
    out, control, rejected, unread = [], collections.Counter(), [], []
    for row in rows():
        names, bracket = candidates(row, found)
        if not names:
            unread.append(row['directory'])
            continue
        proven = row['features']['state'] == 'typeid'
        per_version = []
        for v in names:
            gated = gates.gates(found[row['crate'], v])
            facts = {}
            if not bracket:
                recs, missed = from_locations(row, places.get(row['directory'], ()), gated)
                control['places'] += len(places.get(row['directory'], ()))
                control['places not matched'] += len(missed)
                if proven:
                    for place, conds in recs:
                        full = {f: f in row['features']['on'] for c in conds for f in gates.names(c)}
                        control['gated places in proven crates'] += 1
                        control['contradictions in proven crates'] += gates.value(('all', *conds), full) is False
                for (f, s), keys in closure(recs).items():
                    k = keys[0]
                    facts[f, s] = {'kind': 'location', 'places': len(keys), 'file': k[0], 'line': k[1], 'column': k[2],
                                   'cfg': dict(recs)[k]}
            for text, ((conds, name, line, kind), common) in sorted(literals(gated).items()):
                n = image.count(text.encode())
                if not n:
                    continue
                other = sorted(c for c, b in source.items() if c != row['crate'] and text.encode() in b)
                if text.encode() in paths:
                    other.append('a source path')
                if row['crate'] in SHARED_WITH_FORK:
                    other.append(SHARED_WITH_FORK[row['crate']])
                for f, s in common:
                    if proven:
                        control['unique strings' if not other else 'shared strings'] += 1
                        control['unique strings that are wrong' if not other else 'shared strings that are wrong'] += \
                            (f in row['features']['on']) != s
                    if other:
                        rejected.append([row['directory'], f, s, text, other[:4]])
                        continue
                    if (f, s) not in facts:
                        facts[f, s] = {'kind': 'string', 'texts': [], 'file': name, 'line': line, 'cfg': conds}
                    if facts[f, s]['kind'] == 'string' and len(facts[f, s]['texts']) < 3:
                        facts[f, s]['texts'].append(text)
            real = cargo_features(found[row['crate'], v])
            per_version.append({k: x for k, x in facts.items() if k in real})
        both = set.intersection(*[set(p) for p in per_version])
        if not proven:
            for f, s in sorted(both):
                out.append({'directory': row['directory'], 'crate': row['crate'], 'feature': f, 'state': 'on' if s else 'off',
                            'read': names, 'nearest_releases': bracket, **per_version[-1][f, s]})
        if not proven and any(set(p) != both for p in per_version):
            rejected.append([row['directory'], 'releases differ'])
    rejected = [r for r in rejected if not any(o['directory'] == r[0] and o['feature'] == r[1] for o in out)]
    doc = {'target_sha256': scan.SHA256, 'control': dict(sorted(control.items())), 'packages_searched': len(found),
           'rows_without_source': unread, 'witnesses': out}
    head = json.dumps({k: v for k, v in doc.items() if k != 'witnesses'})[:-1]
    (HERE / 'witnesses.json').write_text(head + ',\n"witnesses": [\n' + ',\n'.join(map(json.dumps, out)) + '\n]}\n')
    (HERE / 'rejected.tsv').write_text('# strings under a gate that another package has too\ndirectory\tfeature\tstate\ttext\talso in\n' + ''.join(
        line + '\n' for line in sorted({'\t'.join(map(str, [*r[:-1], ' '.join(r[-1])])) for r in rejected
                                    if len(r) == 5 and not r[3].isidentifier()})))
    print(json.dumps(doc['control'], indent=1), len(out), 'witnesses')


def check(doc, places, image):
    """Problems of the recorded rows: the gate must decide the feature, and the binary must hold the place or the text."""
    bad = []
    for w in doc['witnesses']:
        name = f"{w['directory']}/{w['feature']}"
        group = [x for x in doc['witnesses'] if x['directory'] == w['directory']]
        got = closure([(i, [tuples(c) for c in x['cfg']]) for i, x in enumerate(group)])
        if (w['feature'], w['state'] == 'on') not in got:
            bad.append(f'{name}: the gate does not decide the feature')
        if w['kind'] == 'location':
            if (w['file'], w['line'], w['column']) not in places.get(w['directory'], ()):
                bad.append(f'{name}: no such Location')
        elif not all(t.encode() in image for t in w['texts']):
            bad.append(f'{name}: a text is absent')
    return bad


def main():
    if '--record' in sys.argv:
        return record(sys.argv[sys.argv.index('--record') + 1:])
    doc, node = json.loads((HERE / 'witnesses.json').read_text()), scan.Node()
    if doc['target_sha256'] != scan.SHA256:
        sys.exit('other target')
    places = versions.positions(node)
    bad = check(doc, places, node.data)
    print(len(doc['witnesses']), 'witnesses;', len(bad), 'problems', *bad)
    print('recorded control:', json.dumps(doc['control']))
    caught = 0
    for i, w in enumerate(doc['witnesses']):  # control: the opposite state, and a moved place or changed text
        flipped = json.loads(json.dumps(doc))
        flipped['witnesses'][i]['state'] = 'off' if w['state'] == 'on' else 'on'
        moved = json.loads(json.dumps(doc))
        if w['kind'] == 'location':
            moved['witnesses'][i]['line'] += 100000
        else:
            moved['witnesses'][i]['texts'][0] += '?!'
        # the rows of one directory are enough
        for d in (flipped, moved):
            d['witnesses'] = [x for x in d['witnesses'] if x['directory'] == w['directory']]
            caught += bool(check(d, places, node.data))
    print('control:', caught, 'of', 2 * len(doc['witnesses']), 'changed rows are refused')
    if bad or caught != 2 * len(doc['witnesses']):
        sys.exit(1)
    print('OK')


if __name__ == '__main__':
    main()
