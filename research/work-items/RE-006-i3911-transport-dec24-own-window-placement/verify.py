#!/usr/bin/env python3
"""Blind relocation placement of nine #3911 windows of node #115: verify.py [--self-test] [--rebuild] [--write]

No arguments: placed.bin follows from the compiled bodies and records.json, and equals #115 outside the relocations that
are still open. --self-test adds corruption controls. --rebuild compiles the six packets twice, each with an empty
CARGO_HOME, places both blind and requires records.json. --write (with --rebuild) refreshes the files. Nothing captured
or built is run.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import copy
import hashlib
import json
import multiprocessing
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT, WI = HERE.parents[2], HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import layout  # noqa: E402
import place  # noqa: E402
from byte_progress import compare  # noqa: E402

uc, placer = place.uc, place.placer
require = uc.require
WINDOWS = {0x2b788e0: 'listener-frame-poll', 0x2ceda40: 'metered-sends', 0x2cedc50: 'metered-sends',
           0x2cedf60: 'metered-sends', 0x4772530: 'rw-action-factory', 0x5a35480: 'forward-loop',
           0x5ab2680: 'tcp-client-polls', 0x5ab2e60: 'tcp-client-polls', 0x5ab4390: 'frame-poll'}


def packet(start):
    """(compiled body, relocations) of the window in the packet that matched it."""
    folder = WI / (layout.PREFIX + WINDOWS[start])
    data = bytes.fromhex((folder / 'rebuilt.hex').read_text())
    row, = (r for r in json.loads((folder / 'records.json').read_text())['records'] if r['start'] == start)
    return data[row['source_offset']:row['source_offset'] + row['source_size']], row['relocations']


def survivor(field):
    """Registry row of a relocation that stays open."""
    row = {k: field[k] for k in ('offset', 'kind', 'addend', 'symbol')} | {'width': 4}
    return row | {'relaxation': 'gottpoff-ie-le'} if field['kind'] == place.GOTTPOFF else row


def record(start, body, fields, target):
    """The record of a window. Fields whose placed value is not that of #115 are kept, but as open."""
    code = target.body(start, len(body))
    for f in fields:
        if f['value'] is not None:
            one = place.fill(body, start, [f])
            f['equal'] = one[f['offset']:f['offset'] + 4] == code[f['offset']:f['offset'] + 4]
        else:
            f['equal'] = False
    left = [survivor(f) for f in fields if not f['equal']]
    result = compare(place.fill(body, start, [f for f in fields if f['equal']]), code, left)
    return dict(start=start, end=start + len(body), packet=layout.PREFIX + WINDOWS[start], compiled_sha256=hashlib.sha256(body).hexdigest(),
                raw_equal_bytes=result['raw_equal_bytes'], fields=fields, surviving_relocations=left)


def check(target, row, placed):
    """Raise ValueError unless the row and the placed body hold against #115."""
    start, size = row['start'], row['end'] - row['start']
    require(start in WINDOWS and target.fdes.get(start, {}).get('end') == row['end'], f'{start:#x}: not a complete FDE')
    body, relocations = packet(start)
    require(len(body) == len(placed) == size, f'{start:#x}: length')
    require(row['compiled_sha256'] == hashlib.sha256(body).hexdigest(), f'{start:#x}: not the matched body of the packet')
    require(sorted((r['offset'], r['kind']) for r in relocations) == [(f['offset'], f['kind']) for f in row['fields']],
            f'{start:#x}: fields are not the relocations of the packet')
    for f in row['fields']:
        require(f['rule'] in place.CERTAIN + place.INPUT + ('group', 'near', 'near-ref', 'sibling', ''), f'{start:#x}: rule')
        require((f['value'] is None) == (f['rule'] == ''), f'{start:#x}: value without a rule')
        if f['equal'] and f['kind'] == placer.PLT32 and body[f['offset'] - 1] in (0xe8, 0xe9):
            to, plt = f['value'] + 4, target.secs['.plt']
            require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'],
                    f'{start:#x}+{f["offset"]:#x}: branch to {to:#x}, not an FDE start')
    require(row['surviving_relocations'] == [survivor(f) for f in row['fields'] if not f['equal']], f'{start:#x}: open fields')
    require(placed == place.fill(body, start, [f for f in row['fields'] if f['equal']]), f'{start:#x}: placed.bin')
    result = compare(placed, target.body(start, size), row['surviving_relocations'])
    require(result['relocation_qualified'], f'{start:#x}: differs from #115 outside open fields')
    require(result['raw_equal_bytes'] == row['raw_equal_bytes'], f'{start:#x}: raw-equal count')


def controls(target, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    i = next(i for i, r in enumerate(rows) if r['surviving_relocations'])

    def first(row, equal):
        return next(f for f in row['fields'] if f['equal'] is equal and f['value'] is not None)

    cases = {'placed value bit': lambda r: first(r, True).update(value=first(r, True)['value'] ^ 1),
             'wrong value called equal': lambda r: first(r, False).update(equal=True),
             'field offset bit': lambda r: first(r, True).update(offset=first(r, True)['offset'] ^ 1),
             'field removed': lambda r: r['fields'].remove(first(r, True)),
             'open field hidden': lambda r: r['surviving_relocations'].pop(),
             'rule name': lambda r: first(r, True).update(rule='x'),
             'window start bit': lambda r: r.update(start=r['start'] ^ 16),
             'window end bit': lambda r: r.update(end=r['end'] ^ 1),
             'compiled digest bit': lambda r: r.update(compiled_sha256=f"{int(r['compiled_sha256'], 16) ^ 1:064x}"),
             'raw-equal count': lambda r: r.update(raw_equal_bytes=r['raw_equal_bytes'] + 1)}
    trials = [(name, damage, bodies[i]) for name, damage in cases.items()]
    trials += [(f'placed.bin bit at {at:#x}', lambda r: None, bodies[i][:at] + bytes([bodies[i][at] ^ 1]) + bodies[i][at + 1:])
               for at in (0, len(bodies[i]) // 2, len(bodies[i]) - 1)]
    for name, damage, body in trials:
        row = copy.deepcopy(rows[i])
        damage(row)
        try:
            check(target, row, body)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')


def built(args):
    name, folder = args
    Path(folder).mkdir()
    return layout.build(name, folder)


def placed_rows(builds):
    target = uc.load_target()
    found = place.windows({name: [p.read_bytes() for p in paths] for name, paths in builds.items()}, WINDOWS)
    for start, (body, _) in found.items():
        require(body == packet(start)[0], f'{start:#x}: the new source positions changed the compiled body')
    return [record(start, body, fields, target) for start, (body, fields) in sorted(found.items())]


def rebuild():
    (ROOT / 'work').mkdir(exist_ok=True)
    context = multiprocessing.get_context('spawn')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, ProcessPoolExecutor(8, context) as pool:
        turns = [{name: pool.submit(built, (name, f'{scratch}/{name}-{turn}')) for name in layout.PACKETS} for turn in 'ab']
        placed = [pool.submit(placed_rows, {name: job.result() for name, job in jobs.items()}) for jobs in turns]
        first, second = (job.result() for job in placed)
    require(first == second, 'the two builds differ')
    print('6 packets built twice, registry-free, empty CARGO_HOME: bodies as matched, placements identical')
    return first


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args(argv)
    path, binary = HERE / 'records.json', HERE / 'placed.bin'
    if args.rebuild or args.write:
        rows = rebuild()
        if args.write:
            lines = [json.dumps(dict(r, fields=0, surviving_relocations=0))[:-1].replace(
                '"fields": 0, "surviving_relocations": 0', '"fields": [\n  ' + ',\n  '.join(map(json.dumps, r['fields'])) +
                '],\n "surviving_relocations": [\n  ' + ',\n  '.join(map(json.dumps, r['surviving_relocations'])) + ']') + '}'
                for r in rows]
            path.write_text('{"target_sha256": "%s",\n"records": [\n%s]}\n' % (uc.SHA256, ',\n'.join(lines)))
            binary.write_bytes(b''.join(place.fill(packet(r['start'])[0], r['start'], [f for f in r['fields'] if f['equal']])
                                        for r in rows))
        require(rows == json.loads(path.read_text())['records'], 'rebuilt placement differs from records.json')
        print('rebuilt placement equals records.json')
    target, data = uc.load_target(), json.loads(path.read_text())
    rows, blob, bodies, at = data['records'], binary.read_bytes(), [], 0
    require(data['target_sha256'] == hashlib.sha256(target.data).hexdigest() == uc.SHA256, 'target digest')
    require([r['start'] for r in rows] == sorted(WINDOWS), 'one record per window')
    tally = {}
    for r in rows:
        bodies.append(blob[at:at + r['end'] - r['start']])
        at += r['end'] - r['start']
        check(target, r, bodies[-1])
        print(f"{r['start']:#x} {r['packet'][len(layout.PREFIX):]}: {r['raw_equal_bytes']}/{len(bodies[-1])} raw-equal, "
              f"{len(r['surviving_relocations'])} of {len(r['fields'])} relocations open")
        for f in r['fields']:
            pair = tally.setdefault(f['rule'] or 'no rule', [0, 0])
            pair[0 if f['equal'] else 1] += 1
    require(at == len(blob), 'placed.bin length')
    print('rule: equal to #115 / not equal: ' + ', '.join(f'{k} {a}/{b}' for k, (a, b) in sorted(tally.items())))
    if args.self_test:
        controls(target, rows, bodies)
    return 0


if __name__ == '__main__':
    sys.exit(main())
