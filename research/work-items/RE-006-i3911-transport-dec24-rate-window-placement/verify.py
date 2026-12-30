#!/usr/bin/env python3
"""Blind relocation placement of four transport windows of node #115: verify.py [--self-test] [--rebuild] [--write]

No arguments: placed.bin follows from bodies.bin and records.json, and equals #115 outside the relocations that are still
open. --self-test adds corruption controls. --rebuild compiles the four packets twice, each with an empty CARGO_HOME,
places both blind and requires the committed files. --write (with --rebuild) refreshes them. The record format and its
checks are those of the packet of the nine own windows. Nothing captured or built is run.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import importlib.util
import json
import multiprocessing
from pathlib import Path
import re
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT, WI = HERE.parents[2], HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
import packets  # noqa: E402
import rate  # noqa: E402

SPEC = importlib.util.spec_from_file_location('transport_i3911_own_window_verify',
                                              WI / 'RE-006-i3911-transport-dec24-own-window-placement/verify.py')
own = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(own)
place, uc, require = rate.rules, rate.rules.uc, rate.rules.uc.require
WINDOWS = {0x47718a0: packets.DRAIN, 0x477dea0: packets.TRACKER, 0x4784130: packets.BUCKETS, 0x5ab6df0: packets.RECEIVE}
FILES = 'bodies.bin', 'placed.bin', 'records.json'


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def offsets(name):
    """Places of the relocations in the packet that matched the window."""
    data = json.loads((WI / name / 'records.json').read_text())
    rows = data['relocations'] if 'relocations' in data else data['records'][0]['relocations']
    return sorted(r['offset'] for r in rows)


def packet(start):
    """(compiled body, places of its relocations) of a window; own.check compares both with the record."""
    at = 0
    for one in sorted(WINDOWS):
        size = uc_target().fdes[one]['end'] - one
        if one == start:
            body = (HERE / 'bodies.bin').read_bytes()[at:at + size]
            kinds = {f['offset']: f['kind'] for f in next(r for r in ROWS if r['start'] == start)['fields']}
            return body, [dict(offset=o, kind=kinds.get(o)) for o in offsets(WINDOWS[start])]
        at += size


ROWS, TARGET = [], []


def uc_target():
    if not TARGET:
        TARGET.append(uc.load_target())
    return TARGET[0]


own.WINDOWS, own.packet, own.layout = WINDOWS, packet, SimpleNamespace(PREFIX='')


def built(name, folder):
    Path(folder).mkdir()
    return packets.build(name, folder)


def placed_window(args):
    start, name, paths = args
    (body, fields), = place.windows({name: [p.read_bytes() for p in paths]}, {start: name}).values()
    for f in fields:  # the number of an unnamed constant depends on the path of the build
        f['symbol'] = re.sub(r'(anon)\.\d+', r'\1', f['symbol'])
    return body, own.record(start, body, fields, uc_target())


def encode(found):
    """The three files as bytes."""
    rows = [row for _, row in found]
    lines = [json.dumps(dict(r, fields=0, surviving_relocations=0))[:-1].replace(
        '"fields": 0, "surviving_relocations": 0', '"fields": [\n  ' + ',\n  '.join(map(json.dumps, r['fields'])) +
        '],\n "surviving_relocations": [\n  ' + ',\n  '.join(map(json.dumps, r['surviving_relocations'])) + ']') + '}' for r in rows]
    return (b''.join(body for body, _ in found),
            b''.join(place.fill(body, r['start'], [f for f in r['fields'] if f['equal']]) for body, r in found),
            ('{"target_sha256": "%s",\n"records": [\n%s]}\n' % (uc.SHA256, ',\n'.join(lines))).encode())


def rebuild():
    (ROOT / 'work').mkdir(exist_ok=True)
    context = multiprocessing.get_context('spawn')
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, ProcessPoolExecutor(4, context) as pool:
        turns = [{n: pool.submit(built, n, f'{scratch}/{i}{turn}') for i, n in enumerate(packets.CASES)} for turn in 'ab']
        placed = [[pool.submit(placed_window, (s, n, jobs[n].result())) for s, n in sorted(WINDOWS.items())] for jobs in turns]
        first, second = ([job.result() for job in jobs] for jobs in placed)
    require(first == second, 'the two builds differ')
    print('4 packets built twice, registry-free, empty CARGO_HOME: bodies and placements identical')
    return encode(first)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args(argv)
    if args.rebuild or args.write:
        new = rebuild()
        for name, data in zip(FILES, new):
            if args.write:
                (HERE / name).write_bytes(data)
            require((HERE / name).read_bytes() == data, f'rebuilt {name} differs')
        print('rebuilt files equal ' + ', '.join(FILES))
    target, data = uc_target(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    ROWS[:] = rows = data['records']
    blob, bodies, at, tally = (HERE / 'placed.bin').read_bytes(), [], 0, {}
    require(data['target_sha256'] == hashlib.sha256(target.data).hexdigest() == uc.SHA256, 'target digest')
    require([r['start'] for r in rows] == sorted(WINDOWS), 'one record per window')
    for r in rows:
        bodies.append(blob[at:at + r['end'] - r['start']])
        at += r['end'] - r['start']
        own.check(target, r, bodies[-1])
        print(f"{r['start']:#x} {r['packet']}: {r['raw_equal_bytes']}/{len(bodies[-1])} raw-equal, "
              f"{len(r['surviving_relocations'])} of {len(r['fields'])} relocations open")
        for f in r['fields']:
            pair = tally.setdefault(f['rule'] or 'no rule', [0, 0])
            pair[0 if f['equal'] else 1] += 1
    require(at == len(blob) == (HERE / 'bodies.bin').stat().st_size, 'length of the bodies')
    print('rule: equal to #115 / not equal: ' + ', '.join(f'{k} {a}/{b}' for k, (a, b) in sorted(tally.items())))
    if args.self_test:
        own.controls(target, rows, bodies)
    return 0


if __name__ == '__main__':
    sys.exit(main())
