#!/usr/bin/env python3
"""Compare the compiled Clearinghouse MessagePack struct-map writers with #115 (RE-002, issue 11389).

Adapted from RE-002-node115-trading-state-encoders/rebuild.py: one build (16 codegen units) of harness/,
compiled in place, searched only over the four functions of scope.txt.

Without arguments: replay bodies.bin and comparison.json, then check that changed inputs are rejected.
--build DIR compiles the harness (DIR new or empty) and searches the functions of scope.txt that no other packet has registered.
--write stores the result and registers its windows.
"""
import argparse
import bisect
import collections
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
spec = importlib.util.spec_from_file_location(
    'action_serializers', ROOT / 'research/work-items/RE-010-alt-action-serializers/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from byte_progress import compare, digest, load_registry, require

CRATE = 'trading_state_encoders'
SHARD = 'research/byte-windows/fp-p12-clearinghouse-rmp.json'
BUILDS = (('', 16),)
CODE_BYTES = 64
FIRST_PARTY_CODE_BYTES = 256
SLUG = 'p12-clearinghouse-rmp'
LABEL = 'Clearinghouse rmp_serde struct-map writer, compiled in RE-002-i11389-p12-clearinghouse-rmp'
STYLE = dict(separators=(',', ':'))
SCOPE = {int(start, 16): int(end, 16) for start, end in map(str.split, (HERE / 'scope.txt').read_text(encoding="utf-8").splitlines())}
COMPONENTS = json.loads((HERE / 'components.json').read_text(encoding="utf-8"))
base.CRATE = CRATE
# Serializer of each window: Vec<u8> for the bodies that write into the Vec in place (the build compiles them from
# Serializer<Vec<u8>>); &mut FallibleWriter where the registered #115 callees of the window say so (0x2d18e80, 0x21fa4a0).
WRITERS = {
    0x274FBA0: 'rmp_serde Serializer<Vec<u8>, StructMapConfig> instance',
    0x5AEC1F0: 'rmp_serde Serializer<Vec<u8>, StructMapConfig> instance, second copy',
    0x27502F0: 'rmp_serde Serializer<&mut FallibleWriter, StructMapConfig> instance (writer type from its registered callees)',
    0x5AEC940: 'rmp_serde Serializer<&mut FallibleWriter, StructMapConfig> instance, second copy (writer type from its registered callees)',
}
OTHER = ('vec_deque..iter..Iter', 'VecDeque$LT$T$C$A$GT$$u20$as$u20$core..cmp..PartialEq', 'ops..function..FnMut', 'defaults10is_default')


def wanted(name):
    return ('erialize' in name and ('serde' in name or CRATE in name)) or any(part in name for part in OTHER)


def build(target, features, units):
    require(not target.exists() or not any(target.iterdir()), f'{target} must be a new or empty directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=str(target.resolve()),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', base.TRIPLE,
                    '--manifest-path', str(HERE / 'harness/Cargo.toml'),
                    *(['-p', CRATE, '--bin', CRATE + '_one', *(['--features', features[4:]] if features[4:] else [])] if features.startswith('bin') else ['--features', features and f'{CRATE}_bin/{features}'])],
                   check=True, env=environment)
    functions, shared = {}, {}
    for path in sorted(target.glob(base.TRIPLE + '/release/deps/*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, data = base.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if wanted(name):
                    functions.setdefault((name, body), (name, body, fields))
    ordered = sorted(functions.values(), key=lambda f: (base.short(f[0]), f[1], f[0]))
    return [(name, body, [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == base.PC32 else w)
                          for f, w in fields]) for name, body, fields in ordered]


def build_all(directory):
    return [f for features, units in BUILDS for f in build(directory / f'units-{units}{features}', features, units)]


def evidence(symbol, size, fields):
    basis = base.evidence(symbol, size, fields)
    if basis is None and CRATE not in symbol and size - 4 * len(fields) >= CODE_BYTES:
        return 'code'
    # A first-party encoder without string literals writes its keys as immediates, which are compared bytes.
    if basis is None and CRATE in symbol and size - 4 * len(fields) >= FIRST_PARTY_CODE_BYTES:
        return 'code'
    return basis


def occupied():
    def own_candidate(w):
        # Placement can supersede the active bytes while retaining this exact comparison.
        if w.get('placement_evidence') and w.get('prior_candidate'):
            prior = w['prior_candidate']
            if all(w[k] == prior[k] for k in ('id', 'start', 'end', 'target', 'evidence')):
                w = prior
        return w['source']['path'].startswith(REL + '/')

    return sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                  if w['target'] == 'node115' and not own_candidate(w))


def free(taken, start, end):
    at = bisect.bisect_left(taken, (end,))
    return not any(stop > start for _, stop in taken[max(0, at - 4):at])


def owners(symbol):
    found = re.findall(CRATE + r'(?:_one)?\.\.(?:\w+\.\.)*(\w+)', symbol)
    return found[-1:]


def search(image, functions):
    taken, by_size = occupied(), collections.defaultdict(list)
    for start, end in image.ends.items():
        if free(taken, start, end):
            by_size[end - start].append(start)
    matches = collections.defaultdict(list)
    for name, body, fields in functions:
        plain = [f for f, _ in fields]
        if len(body) - 4 * len(plain) < 20 or any(f['kind'] not in (2, 4, 9) or f['addend'] != -4 for f in plain):
            continue
        masked = {f['offset'] + i for f in plain for i in range(4)}
        fixed = [i for i in range(len(body)) if i not in masked]
        for start in by_size[len(body)]:
            target = image.body(start)
            if all(target[i] == body[i] for i in fixed) and all(
                    base.refers(image, start, f['offset'], w) is not False for f, w in fields):
                matches[start].append((name, body, fields))
    accepted = {}
    for start, found in matches.items():
        for basis in ('literals', 'code'):
            first = next((f for f in found if evidence(f[0], len(f[1]), f[2]) == basis), None)
            if first and start not in accepted:
                accepted[start] = first, basis
    queue = collections.deque(sorted(accepted))
    while queue:
        caller = queue.popleft()
        for field, what in accepted[caller][0][2]:
            if what[0] == 'symbol' and field['kind'] == base.PLT32:
                callee = image.operand(caller, field['offset'])
                for found in matches.get(callee, []):
                    if found[0] == what[1] and callee not in accepted:
                        accepted[callee] = found, caller
                        queue.append(callee)
    # Only the functions assigned to this packet (scope.txt) are kept; a caller must be one of them.
    accepted = {start: a for start, a in accepted.items() if SCOPE.get(start) == image.ends[start]}
    while lost := [s for s, (_, basis) in accepted.items() if not isinstance(basis, str) and basis not in accepted]:
        for start in lost:
            del accepted[start]
    names = {start: sorted({t for f in matches[start] if CRATE in f[0] for t in owners(f[0])}) for start in accepted}
    return accepted, names


def dependency(symbol):
    if CRATE in symbol:
        return None
    if 'vec_deque' in symbol:
        return 'rust-alloc'
    if '_ZN4core3ops8function' in symbol:
        return 'rust-core'
    return 'vendored-crates'


def describe(record):
    library = dependency(record['symbol'])
    if library:
        return 'foundation', library, f'{library} generic, type arguments not established ({record["symbol"]})'
    types = record['types'] or ['an unnamed type']
    parts = {COMPONENTS.get(t, 'foundation') for t in types}
    what = 'is_default' if 'is_default' in record['symbol'] else 'Serialize'
    return (parts.pop() if len(parts) == 1 else 'foundation'), None, f'{what} for {" or ".join(types)}, {WRITERS[record["start"]]} ({LABEL})'


def measure(image, stored, data):
    starts, total = {r['start']: r for r in stored}, collections.Counter()
    for r in stored:
        start, size = r['start'], r['end'] - r['start']
        require(image.ends.get(start) == r['end'], f'{hex(start)} is not a whole function')
        require(SCOPE.get(start) == r['end'], f'{hex(start)} is not in scope.txt')
        body, target = data[r['source_offset']:r['source_offset'] + size], image.body(start)
        require(digest(body) == r['source_body_sha256'], 'source body')
        require(compare(body, target, r['relocations'])['relocation_qualified'], f'{hex(start)} differs')
        require(len(r['relocations']) == len(r['refers']), 'referents')
        for field, what in zip(r['relocations'], r['refers']):
            checked = base.refers(image, start, field['offset'], what)
            require(checked is not False, f'{hex(start)} refers to something else')
            total['checked_operands' if checked else 'recorded_operands'] += 1
        if isinstance(r['basis'], str):
            require(evidence(r['symbol'], size, list(zip(r['relocations'], r['refers']))) == r['basis'], f'{hex(start)} lacks evidence')
        else:
            caller = starts[r['basis']]
            require(any(f['kind'] == base.PLT32 and image.operand(caller['start'], f['offset']) == start
                        and w == ['symbol', r['symbol']] for f, w in zip(caller['relocations'], caller['refers'])),
                    f'{hex(start)} has no accepted caller')
        kind = dependency(r['symbol']) or 'first-party'
        total['by_' + (r['basis'] if isinstance(r['basis'], str) else 'caller')] += 1
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
        total[kind + ' functions'] += 1
        total[kind + ' bytes'] += size
    total['distinct_bodies'] = len({r['source_offset'] for r in stored})
    return dict(sorted(total.items()))


def controls(image, stored, data):
    r = next(r for r in stored if r['basis'] == 'literals' and any(w[0] == 'bytes' for w in r['refers']))
    fixed = next(i for i in range(r['end'] - r['start']) if all(not f['offset'] <= i < f['offset'] + 4 for f in r['relocations']))
    flipped = bytearray(data)
    flipped[r['source_offset'] + fixed] ^= 1
    flipped = bytes(flipped)

    def rejected(change, changed=data):
        row = json.loads(json.dumps(r))
        change(row)
        try:
            measure(image, [row], changed)
        except (ValueError, SystemExit, AssertionError):
            return True
        return False

    def flip(row):
        row['source_body_sha256'] = digest(flipped[row['source_offset']:row['source_offset'] + row['end'] - row['start']])

    def other_literal(row):
        what = next(w for w in row['refers'] if w[0] == 'bytes')
        what[1] = '7e' * (len(what[1]) // 2)

    def shorter(row):
        row['end'] -= 1

    require(not rejected(lambda row: None), 'the unchanged record must pass')
    result = {'changed code byte': rejected(flip, flipped), 'shorter extent': rejected(shorter), 'other literal': rejected(other_literal)}
    require(all(result.values()), f'controls {result}')
    return result


def windows(image, stored):
    again, proof, result = base.reused(stored), f'{REL}/comparison.json', []
    for index, r in enumerate(stored):
        component, library, label = describe(r)
        kind = 'published-crate rebuild' if library else 'first-party clean-room rebuild'
        if r['start'] in again:
            kind += ' (reused for an additional target copy of the same compiled body)'
        result.append(dict(
            id=f'node115-{SLUG}-{r["start"]:x}', label=label, component=component,
            **({'dependency': library} if library else {}), target='node115', start=r['start'], end=r['end'],
            target_body_sha256=digest(image.body(r['start'])),
            source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=r['source_offset'], body_sha256=r['source_body_sha256']),
            source_kind=kind, boundary_basis='Complete #115 .text FDE; ' + base.BASIS.get(r['basis'], 'called from a matched caller'),
            evidence=proof, relocations=dict(path=proof, pointer=['records', index, 'relocations'])))
    return result


def register(image, stored):
    rows = windows(image, stored)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(',', ':')) + '\n', encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    text = path.read_text(encoding="utf-8")
    index = json.loads(text)
    style = dict(indent=2) if text.startswith("{\n") else STYLE  # keep the format the index has
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('bodies.bin', 'comparison.json'):
        index['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(index, **style) + '\n', encoding="utf-8")
    return len(rows), sum(w['end'] - w['start'] for w in rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = base.Image(base.NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        accepted, names = search(image, build_all(args.build))
        found, data = base.records(image, accepted, b'')
        for r in found:
            r['types'] = names[r['start']]
        text = json.dumps(dict(target_sha256=base.SHA, records=found), separators=(',', ':')) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, 'build differs from stored result')
    stored, data = json.loads(document.read_text(encoding="utf-8"))['records'], bodies.read_bytes()
    print(json.dumps(measure(image, stored, data)))
    print('rejected controls:', json.dumps(controls(image, stored, data)))
    if args.write:
        print('registered functions, bytes:', *register(image, stored))


if __name__ == '__main__':
    main()
