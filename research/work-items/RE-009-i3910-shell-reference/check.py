"""Replay shell-files against node #115 as data. The original verifier is imported unchanged."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

from place import Layout, blinded
from controls import replay
from review import ROOTS, canonical, check, digest, frame, inputs, refs, require, summary

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BEFORE = 'b0e01550aaba13a1c3fe4e4388b7ea714cb933a4cfe04aed5ff52e77529076a0'


def reject(function, *args):
    try:
        function(*args)
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError('control accepted')


def same(have, want):
    require(have == want, 'full comparison')


def baseline(rows, target):
    before = [r for r in json.loads((refs.HERE.parent / 'RE-009-i3910-storage-integration/baseline' / 'records.json').read_bytes())
              if r['start'] in set(map(hex, ROOTS))]
    require(digest(canonical(before)) == BEFORE, 'pinned shell-files records')
    print('Before', summary(before))
    print('After ', summary(rows))
    changed = []
    for old, new in zip(before, rows, strict=True):
        check(target, old)
        check(target, new)
        for key in ('start', 'bytes', 'symbol', 'sha256'):
            same(old[key], new[key])
        for a, b in zip(old['fields'], new['fields'], strict=True):
            for key in ('offset', 'kind', 'delta', 'to'):
                same(a[key], b[key])
            if a['class'] != 'other':
                same(a['class'], b['class'])
                continue
            require(b['class'] == 'code', 'residual or reclassified mismatch')
            changed.append((new['start'], hex(a['offset']), a['to'], a['compiled']['size'],
                            b['compiled']['size'], b['compiled']['function']))
    same(Counter(r[0] for r in changed), dict(zip(map(hex, ROOTS), [6, 4, 3, 6])))
    return changed


def validation(rows, target):
    count = Counter()
    for r in rows:
        for i, f in enumerate(r['fields']):
            bad = deepcopy(r)
            bad['fields'][i]['to'] = 'wrong'
            reject(check, target, bad)
            count['destination'] += 1
            bad = deepcopy(r)
            del bad['fields'][i]
            reject(check, target, bad)
            count['removed'] += 1
            if f['class'] == 'code':
                bad = deepcopy(r)
                bad['fields'][i]['compiled']['sha256'] = '0' * 64
                reject(check, target, bad)
                count['callee'] += 1
            if f['class'] == 'cell':
                bad = deepcopy(r)
                bad['fields'][i]['class'] = 'data'
                reject(check, target, bad)
                count['promoted cell'] += 1
    print('Rejected by verify.check', dict(count))


def compare(rows, compiler, image, bodies):
    report = {}
    for r in rows:
        start = r['start']
        pc = int(start, 16)
        raw = bytes.fromhex(compiler[start]['body'])
        placed = bodies[start]
        goal = image.body(pc, image.fdes[pc]['end'] - pc)
        same(placed, goal)
        equal_frame = frame(image.frame(pc))
        same(refs.uc.differences(compiler[start]['frame'], equal_frame), [])
        fields = {off for f in r['fields'] for off in range(f['offset'], f['offset'] + 4)}
        different = [i for i, (x, y) in enumerate(zip(raw, goal, strict=True)) if x != y]
        require(set(different) <= fields, 'raw differences outside compiler fields')
        report[start] = dict(size=len(goal), raw_equal_bytes=len(raw) - len(different),
                             raw_difference_offsets=different, relocation_bytes=len(fields),
                             raw_sha256=digest(raw), placed_sha256=digest(placed), target_sha256=digest(goal),
                             fde=image.fdes[pc], frame_differences=[])
        for i, c in enumerate(placed):
            reject(same, placed[:i] + bytes([c ^ 1]) + placed[i + 1:], goal)
        reject(same, placed[:-1], goal)
        reject(same, placed + b'\x00', goal)
        print(start, 'raw', len(raw) - len(different), 'non-fields', len(raw) - len(fields),
              'placed', len(placed), 'unwind equal')
    print('Full comparison rejected', sum(map(len, bodies.values())), 'byte flips and', 2 * len(rows), 'lengths')
    return report


def tsv(header, rows):
    return ('\t'.join(header.split()) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in rows)).encode()


def rng_base(image):
    """Two non-generator calls to rand's TLS initialization path, with the same local-exec displacement."""
    found = []
    for start, off in ((0x5bb9730, 0x26), (0x1562120, 0x180)):
        p = start + off
        require(p + 23 <= image.fdes[start]['end'], 'TLS witness bounds')
        b = image.body(p, 23)
        same(b[:12], bytes.fromhex('64488b042500000000488db8'))
        same(b[16:19], bytes.fromhex('31f6e8'))
        same(p + 23 + int.from_bytes(b[19:], 'little', signed=True), 0x5bb9340)
        found.append(int.from_bytes(b[12:16], 'little', signed=True))
    same(*found)
    return found[0]


def helpers(rows, changed, image):
    data = json.loads((HERE / 'helpers.json').read_bytes())
    refs_by_name = {f['compiled']['function']: f['compiled'] for r in rows for f in r['fields']
                    if 'function' in f['compiled']}
    entries = {name: int(to, 16) for _, _, to, _, _, name in changed}
    same(set(data), set(entries))
    same(len(entries), 13)
    results, totals = [], Counter()
    base, seen_tls = rng_base(image), 0
    for name, a in sorted(entries.items(), key=lambda r: r[1]):
        h, ref = data[name], refs_by_name[name]
        mask = [(off, 4) for off in ref['fields']]
        raw = bytes.fromhex(h['body'])
        goal = image.body(a, image.fdes[a]['end'] - a)
        same(len(raw), ref['size'])
        same(digest(refs.raw_equal.closure.masked(raw, mask)), ref['sha256'])
        require(refs.uc.same_code(raw, mask, goal), 'helper shape')
        correct = sum(x == y for x, y in zip(raw, goal, strict=True))
        unmasked = len(raw) - 4 * len(mask)
        totals.update(size=len(raw), raw=correct, outside=unmasked)
        theirs, ours = frame(image.frame(a)), h['frame']
        diff = refs.uc.differences(ours, theirs)
        quality = 'equal'
        if diff:
            same(diff, ['cfa'])
            same(refs.uc.trimmed(bytes.fromhex(ours['cfa'])), refs.uc.trimmed(bytes.fromhex(theirs['cfa'])))
            quality = 'padding'
        if h['tls']:
            same(a, 0x1501360)
            same([(at, add) for at, _, add, *_ in h['tls']], [(18, 8), (41, 0), (810, 0)])
            for at, kind, add, sym, sec, size, typ in h['tls']:
                require('thread14THREAD_RNG_KEY' in sym, 'wrong TLS symbol')
                same((kind, sec, size, typ), (23, 'tbss', 16, 6))
                same(raw[at:at + 4], bytes(4))
                value = int.from_bytes(goal[at:at + 4], 'little', signed=True)
                same(value, base + add)
                reject(same, value, base + add + 1)
                seen_tls += 1
        results.append((hex(a), len(raw), correct, unmasked, len(mask), quality, digest(raw), digest(goal)))
    same(seen_tls, 3)
    same([a for a, _, _, _, _, q, *_ in results if q == 'padding'], ['0x1501360', '0x15b0450'])
    print('13 distinct helpers', dict(totals), '11 unwind equal, 2 padding, 3 TLS fields checked with base', hex(base))
    return results


def main(write):
    image = refs.uc.load_target()
    same(digest(image.data), SHA)
    print('Linux x86-64 node #115', SHA)
    rows = json.loads((HERE / 'records.json').read_bytes())
    compiler = json.loads((HERE / 'compiler.json').read_bytes())
    # Strip the reference classifier outputs (destination and class). Validate only
    # compiler inputs against their pre-classification hashes inside Layout.place.
    projects = [inputs(r) for r in rows]
    same([p['start'] for p in projects], list(map(hex, ROOTS)))
    same(set(compiler), set(map(hex, ROOTS)))
    predictions = []
    for fill in (0, 0xcc):
        layout = Layout(blinded(image, fill))
        bodies, log = layout.place(projects, compiler)
        predictions.append((bodies, log, layout.trace))
        del layout
    same(*predictions)
    bodies, log, trace = predictions[0]
    same((len(bodies), sum(map(len, bodies.values())), len(log)), (4, 3104, 114))
    print('Both joint erasures agree', len(log), 'fields and', len(trace), 'other operands checked')
    report = compare(rows, compiler, image, bodies)
    target = refs.Target()
    changed = baseline(rows, target)
    validation(rows, target)
    replay(rows, target, json.loads((HERE / "negative.json").read_bytes()))
    support = helpers(rows, changed, image)
    witness = [(a, *trace[a]) for a in sorted(trace, key=lambda k: int(k, 16))]
    files = {
        'helpers.tsv': tsv('start size raw_equal outside_fields fields unwind raw_sha256 target_sha256', support),
        'comparison.json': canonical(report) + b'\n',
        'placements.tsv': tsv('root offset operand_target encoded_hex evidence', log),
        'witnesses.tsv': tsv('operand_va function instruction_hex destination', witness),
        'improvements.tsv': tsv('root offset destination old_bytes new_bytes compiler_symbol', changed),
    }
    for name, data in files.items():
        if write:
            (HERE / name).write_bytes(data)
        same((HERE / name).read_bytes(), data)
    print('19 prior differences resolved, no class regressions, 3 argument cell uses retained')


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--write']), 'check.py [--write]')
    main('--write' in sys.argv)
