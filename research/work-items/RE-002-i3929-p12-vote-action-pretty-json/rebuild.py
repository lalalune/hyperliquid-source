"""Match compiled JSON writers of VoteGlobalAction with #115 and check what each one refers to.

Without arguments: replay bodies.bin and records.json against the target.
--build DIR compiles the harness in every recorded layout and searches all target functions again;
the result must equal the stored one. With --write it is stored and the new windows are registered.
The matcher (objects, operands, evidence rules) is the one of RE-010-alt-action-serializers.
"""
import argparse
import bisect
import collections
import importlib.util
import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
spec = importlib.util.spec_from_file_location(
    'alt_action_serializers', ROOT / 'research/work-items/RE-010-alt-action-serializers/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
require, digest = base.require, base.digest

SHARD = 'research/byte-windows/dep-vendored-crates-p12.json'
UNITS = (3, 5)
# Cargo hashes absolute paths of path dependencies into crate names, and rustc orders units by name.
FIXED = Path('/tmp/node115-re002-p12-vote-action-pretty-json')
# The three #115 copies of the VoteGlobalAction writer for indented JSON (7,646, 6,937 and 7,624 bytes).
# They are not matched here. They only show which field and variant writers they call.
VOTE_ACTION = {0x28f20d0, 0x46b9320, 0x53bda70}


def build(directory, units):
    target = directory / f'units-{units}'
    require(not target.exists(), f'{target} must be a new directory')
    environment = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target.resolve()),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', base.TRIPLE,
                    '--manifest-path', str(FIXED / REL / 'harness/Cargo.toml')], check=True, env=environment)
    functions, shared = {}, {}
    for path in sorted(target.glob(base.TRIPLE + '/release/deps/*.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            found, data = base.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                if 'erialize' in name:
                    functions[name, body] = name, body, fields
    ordered = sorted(functions.values(), key=lambda f: (base.short(f[0]), f[1], f[0]))
    return [(name, body, [(f, shared.get(w[1], w) if w[0] == 'symbol' and f['kind'] == base.PC32 else w)
                          for f, w in fields]) for name, body, fields in ordered]


def callers(image, starts):
    """Functions with a direct call or tail jump to each start."""
    import numpy
    text = next(s for s in image.sections if s['name'] == '.text')
    code = numpy.frombuffer(image.data, numpy.uint8, text['size'], text['offset'])
    at = numpy.nonzero((code[:-5] == 0xe8) | (code[:-5] == 0xe9))[0]
    delta = sum(code[at + 1 + i].astype(numpy.int64) << (8 * i) for i in range(4))
    aim = text['address'] + at + 5 + numpy.where(delta >= 1 << 31, delta - (1 << 32), delta)
    order, found = sorted(image.ends), collections.defaultdict(set)
    keep = numpy.isin(aim, numpy.array(sorted(starts)))
    for source, goal in zip(at[keep] + text['address'], aim[keep]):
        owner = order[bisect.bisect(order, int(source)) - 1]
        if source < image.ends[owner]:
            found[int(goal)].add(owner)
    return found


def callee_conflicts(image, accepted, group):
    """Source callees that would have to be two target functions at once, per copy of the enum writer."""
    seen, conflicts = collections.defaultdict(set), []
    for start, ((name, _, fields), _) in accepted.items():
        for field, what in fields:
            if what[0] == 'symbol' and field['kind'] == base.PLT32:
                seen[group[start], what[1]].add(image.operand(start, field['offset']))
    for key, goals in seen.items():
        if len(goals) > 1:
            conflicts.append((key, sorted(goals)))
    return len(seen), conflicts


def find(image, directory):
    merged, log = {}, []
    FIXED.symlink_to(ROOT)  # fails if another build is using it
    try:
        for units in UNITS:
            functions = build(directory, units)
            accepted = base.search(image, functions)
            parents = callers(image, accepted)
            group = {s: min(parents[s] & VOTE_ACTION, default=0) for s in accepted}
            pairs, conflicts = callee_conflicts(image, {s: a for s, a in accepted.items() if group[s]}, group)
            log.append(dict(units=units, compiled=len(functions), accepted=len(accepted),
                            called_by_vote_action=sum(map(bool, group.values())),
                            callees=pairs, conflicts=[[hex(g) for g in goals] for _, goals in conflicts]))
            for start, value in accepted.items():
                merged.setdefault(start, value)
            # A copy accepted through its caller needs that caller's record from the same build.
            for start, (_, basis) in accepted.items():
                if not isinstance(basis, str) and merged[start][1] == basis:
                    merged[basis] = accepted[basis]
    finally:
        FIXED.unlink()
    return merged, log


def label(record, parents):
    symbol, words = record['symbol'], [bytes.fromhex(w[1]) for w in record['refers'] if w[0] == 'bytes']
    key = next((w.decode() for w in words if w.isalnum() and len(w) <= 3), None)
    if parents & VOTE_ACTION:
        variant = f' (variant {key})' if key and 'variant' in symbol else ''
        return f'serde_json 1.0.154 writer called by the indented-JSON VoteGlobalAction writer{variant}: {symbol}'
    return f'serde_json/serde_core generic instance, caller not established: {symbol}'


def window(index, record, image, parents):
    evidence = f'{REL}/records.json'
    return dict(id=f'node115-p12-vote-json-{record["start"]:x}', label=label(record, parents),
                component='action-wire' if parents & VOTE_ACTION else 'foundation', dependency='vendored-crates',
                target='node115', start=record['start'], end=record['end'],
                target_body_sha256=digest(image.body(record['start'])),
                source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=record['source_offset'],
                            body_sha256=record['source_body_sha256']),
                source_kind='published-crate rebuild', boundary_basis='Complete #115 .text FDE; '
                + base.BASIS.get(record['basis'], 'called from a matched caller'),
                evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations']))


def register(image, stored):
    """Register library generics that no other packet holds. Own-type bodies are only recorded."""
    path, index_path = ROOT / SHARD, ROOT / 'research/byte-windows.json'
    shard = json.loads(path.read_text(encoding="utf-8")) if path.exists() else dict(schema_version=1, windows=[])
    shard['windows'] = [w for w in shard['windows'] if not w['source']['path'].startswith(REL + '/')]
    taken = sorted((w['start'], w['end']) for w in base.load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['source']['path'].startswith(REL + '/'))
    parents, added = callers(image, [r['start'] for r in stored]), []
    for index, record in enumerate(stored):
        at = bisect.bisect_left(taken, (record['end'],))
        free = not any(end > record['start'] for _, end in taken[max(0, at - 4):at])
        if free and not base.own(record['symbol']):
            added.append(window(index, record, image, parents[record['start']]))
    shard['windows'] += added
    path.write_text(json.dumps(shard, separators=(',', ':')) + '\n', encoding="utf-8")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('bodies.bin', 'records.json'):
        index['evidence_sha256'][f'{REL}/{name}'] = digest((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    return len(added), sum(w['end'] - w['start'] for w in added)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = base.Image(base.NODE.read_bytes())
    document, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        args.build.mkdir(parents=True, exist_ok=True)
        merged, log = find(image, args.build.resolve())
        for line in log:
            print(json.dumps(line))
        found, data = base.records(image, merged, b'')
        text = json.dumps(dict(target_sha256=base.SHA, records=found), separators=(',', ':')) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, 'build differs from stored result')
            print('build equals the stored result')
    stored = json.loads(document.read_text(encoding="utf-8"))['records']
    print(json.dumps(base.measure(image, stored, bodies.read_bytes())))
    if args.write:
        print('registered functions, bytes:', *register(image, stored))


if __name__ == '__main__':
    main()
