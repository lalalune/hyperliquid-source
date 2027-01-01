#!/usr/bin/env python3
"""Blind values for transport fields of node #115 that were only read before: verify.py [--self-test] [--rebuild] [--write]

No option: the fields are those that transport-relocations-final read in the 34 windows; each stored value is compared with
#115 again and each `local` choice is made again. --rebuild compiles every harness twice, each time with an empty
CARGO_HOME, places the fields and requires records.json. --write stores the records. Nothing captured or built is run.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import copy
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(HERE))
import local  # noqa: E402

uc, placer, closure = local.uc, local.placer, local.units.raw_equal.closure
require = closure.require
T = 'RE-006-node115-transport-'
FINAL = WI / 'RE-012-i3911-transport-relocations-final/comparison.json'
SOURCES = {  # harness: (packet with HARNESSES, windows)
    'alert': (T + 'unwind-closure-dec24', (0x4761d30, 0x4761430)),
    'async-greeting': (T + '4of4-dec24-unwind-wave2', (0x2ced620, 0x5ab5b50)),
    'lz4-timing': (T + '4of4-dec24-unwind-wave2', (0x47721f0,)),
    'stream-connect': (T + '4of4-dec24-unwind-wave3', (0x2b782e0,)),
    'alert-decoder': (T + '4of4-dec24-unwind-wave3', (0x477ad40,)),
    'blocking-recv': (T + '4of4-dec24-unwind-wave3', (0x5ab6df0,)),
    'profiled-mutex': (T + '4of4-dec24-unwind-wave4', (0x5ab1ce0, 0x5ab20d0, 0x5ab2500, 0x4774c50, 0x58299a0, 0x5829b20,
                                                       0x5829c20)),
    'write-sampling': (T + '4of4-dec24-unwind-wave4', (0x4771dc0, 0x567bb70, 0x5626340)),
    'lz4-decoder': (T + '4of4-dec24-unwind-wave4', (0x477f8c0,)),
    'lock-delay': (T + '4of4-dec24-unwind-wave5', (0x4774080, 0x47742b0, 0x47744e0)),
    'digest-debug': (T + '4of4-dec24-unwind-wave5', (0x5a2ead0,)),
    'alert-save': (T + '4of4-dec24-unwind-wave5', (0x4773b90,)),
    'ip-config-reader': (T + '4of4-dec24-data-wave1', (0x47735e0, 0x50dd140)),
    'b-write-sampling': (T + '4of4-dec24-data-wave3', (0x4784750,)),
    'elf-rmp-struct-readers': (T + '4of4-dec24-data-wave3', (0x4bd33e0,)),
    'tracker': (T + '4of4-dec24-data-wave6', (0x477dea0,)),
    'local-semaphore': (T + '4of4-dec24-data-wave7', (0x476fb90,)),
    'writer-drain': (WI / 'RE-012-i3911-writer-drain', (0x476be20, 0x47718a0)),
    'reply': (WI / 'RE-012-node115-runtime-high-rpc-reply/model', (0x57e2590,)),
    'json-readers': ('build.sh', (0x526d450,)),
}
HOME = {start: name for name, (_, starts) in SOURCES.items() for start in starts}


def read_fields():
    """{window: {offset: decoded #115 address, or thread-local offset}} of the fields that only the final packet read."""
    out = {}
    for row in json.loads(FINAL.read_text())['records']:
        if row['start'] in HOME:
            out[row['start']] = {f[0]: f for f in row['fields'] if f[6] == 'read'}
    require(sorted(out) == sorted(HOME), 'windows of transport-relocations-final')
    return out


def without_support():
    """(window, offset) of every read field for which no earlier packet has a value placed blind."""
    whole, some = set(), set()
    for path in sorted(WI.glob('RE-006-node115-transport-4of4-dec24-raw-equal-wave*/records.json')):
        whole |= {int(r['start'], 16) for r in json.loads(path.read_text())}
    for kind in ('own', 'rate'):
        for row in json.loads((WI / f'RE-006-i3911-transport-dec24-{kind}-window-placement/records.json').read_text())['records']:
            left = {f['offset'] for f in row['surviving_relocations']}
            some |= {(row['start'], f['offset']) for f in row['fields'] if f['offset'] not in left}
    return {(r['start'], f[0]) for r in json.loads(FINAL.read_text())['records'] if r['start'] not in whole
            for f in r['fields'] if f[6] == 'read'} - some


def blinded():
    target = uc.load_target()
    every = [(r['start'], r['end']) for r in json.loads(FINAL.read_text())['records']]
    return local.own.Node(target, every)


def compile_harness(name, out, env):
    """Folders with the objects of a harness."""
    source, _ = SOURCES[name]
    if source == 'build.sh':
        packet = WI / 'RE-002-node115-elf-json-struct-readers'
        require('registry+' not in (packet / 'Cargo.lock').read_text(), f'{packet}: registry source')
        closure.run(['bash', packet / 'build.sh', out], env)
        return [out / kind / 'objects' for kind in ('first', 'second')]
    if isinstance(source, Path):
        return [closure.cargo(source, out, dict(env, RUSTFLAGS='-Csave-temps'))]
    spec = importlib.util.spec_from_file_location('harness_packet', WI / source / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(WI / source))
    spec.loader.exec_module(module)
    build = module.HARNESSES[name]
    folders = (build[0] if isinstance(build, tuple) else build)(out, env)
    return folders if isinstance(folders, (list, tuple)) else [folders]


def programs(folders):
    """Relocatable objects by the program or library they belong to."""
    out = defaultdict(list)
    for path in sorted({p for f in folders for p in sorted(Path(f).rglob('*.o')) if 'no-opt' not in p.name}):
        data = path.read_bytes()
        if data[:4] == b'\x7fELF' and struct.unpack_from('<HH', data, 16) == (1, 62):
            out[str(path.parent), path.name.split('.')[0]].append(data)
    return out


def job(args):
    name, turn, scratch = args
    out, home = Path(scratch) / f'{name}-{turn}', Path(scratch) / f'{name}-{turn}-home'
    out.mkdir()
    home.mkdir()
    node, library, families = blinded(), placer.library(), {}
    target, wanted, found = node.target, SOURCES[name][1], defaultdict(list)
    try:
        for blobs in programs(compile_harness(name, out, closure.environment(home))).values():
            hits = []
            for number, obj in enumerate(uc.Object(b) for b in blobs):
                for names, sec, offset, size in obj.functions():
                    for start in wanted:
                        if target.fdes[start]['end'] - start == size:
                            body, fields = obj.body(sec, offset, size)
                            code = target.body(start, size)
                            if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code):
                                hits.append((start, number, sec, offset, size))
            if hits:
                build = placer.Build(blobs, library)
                engine = local.Placer(node, build)
                tls = engine.tls()
                for start, number, sec, offset, size in hits:
                    found[start].append(local.place(node, engine, tls, build.objects[number], sec, offset, size, start, families))
    finally:
        shutil.rmtree(out)
    rows = {}
    for start in wanted:
        require(found[start], f'{start:#x}: no compiled function of {name} has its code')
        # Of several compiled functions with the code, those with the fewest open fields; where they differ, no value.
        least = min(sum(not f[3] for f in fields) for fields in found[start])
        some = [fields for fields in found[start] if sum(not f[3] for f in fields) == least]
        rows[start] = [first if all(f[i][3:5] == first[3:5] for f in some) else first[:3] + ['', None, []]
                       for i, first in enumerate(some[0])]
    scores = [sum(f.score()[i] for f in families.values()) for i in (0, 1)]
    return rows, scores


def rebuild():
    (closure.ROOT / 'work').mkdir(exist_ok=True)
    jobs = [(name, turn) for turn in 'ab' for name in SOURCES]
    with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as scratch, ProcessPoolExecutor(
            int(os.environ.get('CLOSURE_PARALLEL', '6')), multiprocessing.get_context('spawn'), max_tasks_per_child=1) as pool:
        done = list(pool.map(job, [(*j, scratch) for j in jobs]))
    half = len(SOURCES)
    require(done[:half] == done[half:], 'the two builds differ')
    wanted, node, rows = read_fields(), blinded(), []
    for name, (placed, _) in zip(SOURCES, done):
        for start, fields in placed.items():
            size = node.target.fdes[start]['end'] - start
            rows.append({'start': hex(start), 'bytes': size, 'harness': name, 'fields': [
                dict(offset=at, kind=kind, symbol=symbol, rule=rule, value=value, copies=copies,
                     equal=None if value is None else value == native(node.target, start, at, kind))
                for at, kind, symbol, rule, value, copies in fields if at in wanted[start]]})
    rows.sort(key=lambda r: int(r['start'], 16))
    return {'target_sha256': uc.SHA256, 'local_rule_on_other_functions': [sum(d[1][i] for d in done[:half]) for i in (0, 1)],
            'windows': rows}


def native(target, start, at, kind):
    """What #115 has in a field: S + A of an address, or the thread-local offset."""
    word, = struct.unpack('<i', target.body(start, at + 4)[at:])
    return word if kind in local.THREAD_LOCAL else start + at + word


def check(node, wanted, data):
    target = node.target
    require(data['target_sha256'] == uc.SHA256 == closure.sha(target.data), 'target digest')
    require([int(r['start'], 16) for r in data['windows']] == sorted(HOME), 'one record per window')
    for row in data['windows']:
        start = int(row['start'], 16)
        require(target.fdes[start]['end'] - start == row['bytes'] and row['harness'] == HOME[start], f'{start:#x}: extent')
        require(node.is_measured(start) and node.data[start - node.text['address'] + node.text['offset']] == 0xcc,
                f'{start:#x}: not blinded')
        require([f['offset'] for f in row['fields']] == sorted(wanted[start]), f'{start:#x}: not the fields that were read')
        for f in row['fields']:
            where = f"{start:#x}+{f['offset']}"
            if f['rule'] == '':
                require(f['value'] is None and f['equal'] is None, f'{where}: open field with a value')
                continue
            require(f['rule'] in local.KEPT, f'{where}: rule')
            require(f['equal'] == (f['value'] == native(target, start, f['offset'], f['kind'])), f'{where}: verdict')
            if f['rule'] == 'local':
                require(local.Family(node, f['copies']).agree(start) == f['value'] + 4, f'{where}: another copy')
            if f['equal'] and target.body(start, f['offset'])[-1] in (0xe8, 0xe9) and f['kind'] == placer.PLT32:
                to, plt = f['value'] + 4, target.secs['.plt']
                require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'], f'{where}: not an FDE start')


def controls(node, wanted, data):
    def first(rows, rule, equal=True):
        return next(f for r in rows['windows'] for f in r['fields'] if f['rule'] == rule and f['equal'] is equal)

    def spoil_copies(rows):
        f = first(rows, 'local')
        f['copies'] = [c for c in f['copies'] if c != f['value'] + 4]

    def another(rows):
        f = first(rows, 'local')
        f['value'] = next(c for c in f['copies'] if c != f['value'] + 4) - 4
        f['equal'] = False

    cases = {
        'value bit': lambda r: first(r, 'content').update(value=first(r, 'content')['value'] ^ 1),
        'thread-local bit': lambda r: first(r, 'tls').update(value=first(r, 'tls')['value'] ^ 1),
        'wrong value called equal': lambda r: first(r, 'content', False).update(equal=True),
        'equal value called wrong': lambda r: first(r, 'content').update(equal=False),
        'another copy, called wrong': another, 'chosen copy left out': spoil_copies,
        'rule name': lambda r: first(r, 'content').update(rule='near'),
        'field left out': lambda r: r['windows'][0]['fields'].pop(),
        'field offset': lambda r: r['windows'][0]['fields'][0].update(offset=r['windows'][0]['fields'][0]['offset'] ^ 1),
        'open field with a value': lambda r: first(r, '', None).update(value=0),
        'window size': lambda r: r['windows'][0].update(bytes=r['windows'][0]['bytes'] - 1),
        'target digest': lambda r: r.update(target_sha256='0' + uc.SHA256[1:])}
    for name, damage in cases.items():
        rows = copy.deepcopy(data)
        damage(rows)
        require(rows != data, f'control without effect: {name}')
        reject(name, node, wanted, rows)
    unblinded = copy.copy(node)
    unblinded.data = node.target.data
    reject('unblinded image', unblinded, wanted, data)


def reject(name, node, wanted, rows):
    try:
        check(node, wanted, rows)
    except ValueError as error:
        print(f'control rejected: {name} ({error})')
    else:
        raise SystemExit(f'control accepted: {name}')


def main():
    ap = argparse.ArgumentParser()
    for option in ('--self-test', '--rebuild', '--write'):
        ap.add_argument(option, action='store_true')
    args, path = ap.parse_args(), HERE / 'records.json'
    if args.rebuild or args.write:
        built = json.loads(json.dumps(rebuild()))
        print(f'{len(SOURCES)} harnesses built twice, registry-free, empty CARGO_HOME: placements identical')
        if args.write:
            path.write_text(json.dumps(built, indent=1) + '\n')
        require(built == json.loads(path.read_text()), 'rebuilt placement differs from records.json')
        print('rebuilt placement equals records.json')
    data, node, wanted = json.loads(path.read_text()), blinded(), read_fields()
    check(node, wanted, data)
    fields = [f for r in data['windows'] for f in r['fields']]
    verdicts = Counter(f['equal'] for f in fields)
    print(f"{len(data['windows'])} windows, {len(fields)} fields that were only read: {verdicts[True]} placed blind and equal, "
          f'{verdicts[False]} placed wrong, {verdicts[None]} open')
    alone = without_support()
    new = sum((int(r['start'], 16), f['offset']) in alone for r in data['windows'] for f in r['fields'] if f['equal'])
    print(f'transport fields without a blind value in an earlier packet: {len(alone)}; {new} of them have one here')
    rules = Counter((f['rule'], f['equal']) for f in fields if f['rule'])
    print('equal/placed by rule: ' + ', '.join(f'{r} {rules[r, True]}/{rules[r, True] + rules[r, False]}'
                                              for r in local.KEPT if rules[r, True] + rules[r, False]))
    wrong = [(int(r['start'], 16), f) for r in data['windows'] for f in r['fields'] if f['equal'] is False]
    same = sum(native(node.target, s, f['offset'], f['kind']) + 4 in local.units.ranges.twins(node, f['value'] + 4)
               for s, f in wrong if f['value'] + 4 in node.target.fdes)
    print(f'of the {len(wrong)} wrong values {same} name another copy: a function with the code of the one that #115 names')
    right, given = data['local_rule_on_other_functions']
    print(f'local rule on other functions of #115: right {right} of {given}')
    print('windows without a wrong or open field: ' + ' '.join(
        r['start'] for r in data['windows'] if all(f['equal'] for f in r['fields'])))
    if args.self_test:
        controls(node, wanted, data)
    return 0


if __name__ == '__main__':
    sys.exit(main())
