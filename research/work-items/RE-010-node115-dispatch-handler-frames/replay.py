"""RE-010 #3924 #11364. Compare 26 action-dispatch frames with their #115 FDEs."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
spec = importlib.util.spec_from_file_location('handler_build', HERE / 'rebuild.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
import unwind_compare_115 as u
from byte_progress import compare
from unwind_compare_115 import require

WORK = build.WORK
REPORT = HERE / 'frames.json'
REFS = {'register_user': (0x285c730, 0x5342cd0), 'set_user': (0x23853b0, 0x532ec80)}
KEYS = {'dex_name_key_7c0': 0x5349d90, 'dex_name_key_1330': 0x5349ec0}
OBJECTS = {
    'RE-002-node115-l1map-keys-collect': ('9from_iter17h', (0x2360840, 0x236fc70, 0x5b84ad0, 0x5ba1990)),
    'RE-004-i3908-p02l-journal-writer': ('journal_51fcd30', (0x51fcd30,)),
    'RE-010-node115-override-layout': ('8resolver7resolve17h', (0x55e8d30,)),
    'RE-010-node115-reduction-classifier': ('3red8reducing17h', (0x41d5cb0,)),
    'RE-010-node115-trailing-stop-handler': ('6amount9wire_size', (0x1506710,)),
    'RE-001-i3917-action-dispatch-error-vec': ('4errs3one17h', (0x420cba0,)),
}
PADDING = {0x2608f40, 0x420cba0, 0x55f3d50, 0x5869130}


def sha(body):
    return hashlib.sha256(body).hexdigest()


def encode(frame):
    return {key: value.hex() if isinstance(value, bytes) else value for key, value in frame.items()}


def fields_from(obj, section, pos, size):
    return [dict(offset=at-pos, width=4, kind=kind, addend=add)
            for at, (kind, _, add) in sorted(obj.relocations(section).items()) if pos <= at < pos+size]


def evidence(t, start, packet, symbol, source, fields, compiled):
    target = t.frame(start)
    require(len(source) == target['range'] == compiled['range'], 'frame extent')
    native = t.body(start, len(source))
    metrics = compare(source, native, fields)
    require(metrics['relocation_qualified'], 'text outside operands')
    status = u.cause(compiled, target)
    require(status == ('padding' if start in PADDING else 'equal'), f'{start:#x} {status}')
    return dict(start=start, packet=packet, symbol=symbol, body=source.hex(), fields=fields,
                source_sha256=sha(source), target_sha256=sha(native), comparison=metrics, result=status,
                compiled_frame=encode(compiled), target_frame=encode(target))


def objects(t, paths, packet, fragment, starts):
    """Select complete functions by symbol, size and every byte outside actual ELF relocations."""
    found = {}
    sizes = {s: t.frame(s)['range'] for s in starts}
    for path in sorted(paths):
        obj = u.Object(path.read_bytes())
        for names, section, pos, n in obj.functions():
            matches = [name for name in names if fragment in name]
            if not matches or n not in sizes.values():
                continue
            name, = matches
            body, mask = obj.body(section, pos, n)
            fields = fields_from(obj, section, pos, n)
            require([(f['offset'], 4) for f in fields] == list(mask), 'unexpected relaxation')
            for s in starts:
                if n == sizes[s] and u.same_code(body, mask, t.body(s, n)):
                    row = evidence(t, s, packet, name, body, fields, obj.frame(section, pos))
                    require(found.setdefault(s, row) == row, f'ambiguous object at {s:#x}')
    require(set(found) == set(starts), f'{packet} missing {set(starts)-set(found)}')
    return list(found.values())


def selectors(t):
    for label, source, old, starts in [
        *((key, 'both', key, addresses) for key, addresses in REFS.items()),
        *((key, 'keys', 'baseline', (va,)) for key, va in KEYS.items()),
    ]:
        packet = 'paired-referrers' if label in REFS else 'dex-name-keys'
        obj = u.Object((WORK / (old + '.o')).read_bytes())
        symbol = 'nested' if label in REFS else label
        (_, sec, off, n), = [f for f in obj.functions() if any(symbol in name for name in f[0])]
        original, _ = obj.body(sec, off, n)
        before = obj.frame(sec, off)
        for row in objects(t, [WORK / (source + '.o')], packet, label, starts):
            start = row['start']
            require(original.hex() == row['body'] and fields_from(obj, sec, off, n) == row['fields'],
                    'baseline body or relocations changed')
            target = t.frame(start)
            if label in REFS:
                expect = 'padding'
                site, slot, addr = (67, 0x64e6a38, 0x3c193d0) if label == 'register_user' else (75, 0x64e50b0, 0x3c17590)
            else:
                expect = 'call-site-ranges'
                site, slot, addr = 66, 0x64e6a68, 0x446af70
                require(target['sites'] == [(0, 122, 0, 0), (122, 13, 264, 0),
                                            (267, 10, 285, 1), (277, 14, 0, 0)], 'DEX sites')
                require(before['sites'] == target['sites'][1:], 'unexpected prior DEX coverage')
            require(u.cause(before, target) == expect, 'counterexample')
            raw = t.body(start, n)
            dest = start + site + 4 + struct.unpack_from('<i', raw, site)[0]
            require(raw[site-2:site] == b'\xff\x15' and slot == dest
                    and t.slots[dest] == hex(addr), 'lookup or writer slot')
            row.update(baseline=encode(before), baseline_result=expect, slot=dest, pointee=addr)
            yield row


def linked(t):
    from elftools.elf.elffile import ELFFile
    fdes = {start: fde['end'] for start, fde in t.fdes.items()}
    for name, suffix in build.SCOPES.items():
        packet = 'RE-010-node115-dispatch-low-' + suffix
        v = runpy.run_path(str(build.ITEMS / packet / 'verify.py'))
        path = WORK / 'scope-target/release' / name
        with path.open('rb') as handle:
            records, data = v['extract'](ELFFile(handle))
        with (build.ROOT / u.TARGET).open('rb') as handle:
            v['replay'](ELFFile(handle), fdes, records, data)
        image = u.Image(path.read_bytes())
        for r in records if isinstance(records, list) else [records]:
            start, base = r['start'], r['compiled_start']
            fields = [{k: field[k] for k in ('offset', 'width', 'kind', 'addend')} for field in r['relocations']]
            body = image.body(base, r['end']-start)
            require(sha(body) == r['source_body_sha256'], 'linked body')
            yield evidence(t, start, packet, image.names[base], body, fields, image.frame(base))
    v = runpy.run_path(str(build.SPOT / 'verify.py'))
    r = v['inspect'](WORK / 'send', 'timed')
    start = v['COPIES']['timed'][0]
    native = v['target']()['timed']
    v['compare'](r, native, 'timed')
    v['controls'](r, native, 'timed')
    image = u.Image((WORK / 'send').read_bytes())
    fields = [{k: f[k] for k in ('offset', 'width', 'kind', 'addend')} for f in r['fields']]
    yield evidence(t, start, build.SPOT.name, image.names[r['va']], bytes.fromhex(r['body']),
                   fields, image.frame(r['va']))


def measure(t):
    rows = list(selectors(t))
    cache = build.ROOT / 'work/action-dispatch-unwind/objs'
    for packet, (fragment, starts) in OBJECTS.items():
        rows.extend(objects(t, (cache / packet).glob('*.o'), packet, fragment, starts))
    rows.extend(objects(t, (build.ROOT / 'work/l1-direct-link/first').glob('probe.*.rcgu.o'),
                        build.DIRECT.name, '5probe6linked17h', (0x2cfe960,)))
    rows.extend(objects(t, [WORK / 'delegate.o'], 'RE-008-staking-token-delegate', 'token_delegate', (0x55f3d50,)))
    for start, fragment in [(0x4d8e0a0, 'diag..FActionSuccess'), (0x59227c0, 'diag..FSignedActionResult')]:
        rows.extend(objects(t, (WORK / 'lines').glob('hl.node.*.o'), build.LINES.name, fragment, (start,)))
    rows.extend(linked(t))
    return dict(target_sha256=u.SHA256, rows=sorted(rows, key=lambda r: r['start']))


def decode(frame):
    result = dict(frame)
    for field in ('cie', 'cfa', 'lsda'):
        if result[field] is not None:
            result[field] = bytes.fromhex(result[field])
    for field in ('types', 'sites'):
        if result[field] is not None:
            if field == 'sites':
                result[field] = [tuple(r) for r in result[field]]
            else:
                result[field] = tuple(result[field])
    if result['filters'] is not None:
        result['filters'] = {int(k): tuple(v) for k, v in result['filters'].items()}
    return result


def verify(t, report):
    require(report['target_sha256'] == u.SHA256, 'wrong target')
    rows = report['rows']
    expected = {s for _, starts in OBJECTS.values() for s in starts}
    expected.update(s for pair in REFS.values() for s in pair)
    expected.update(KEYS.values())
    expected.update((0x250f3d0, 0x25e3b00, 0x25e4030, 0x25e4260, 0x2608f40, 0x2bdb920,
                     0x2cfe960, 0x4d8e0a0, 0x55f3d50, 0x5869130, 0x59227c0))
    require([r['start'] for r in rows] == sorted(expected), 'scope')
    for r in rows:
        s = r['start']
        target = t.frame(s)
        compiled = decode(r['compiled_frame'])
        if s in KEYS.values() or any(s in pair for pair in REFS.values()):
            verdict = 'call-site-ranges' if s in KEYS.values() else 'padding'
            require(u.cause(decode(r['baseline']), target) == r['baseline_result'] == verdict, 'old frame')
            require(t.slots[r['slot']] == hex(r['pointee']), 'slot')
        fresh = evidence(t, s, r['packet'], r['symbol'], bytes.fromhex(r['body']), r['fields'], compiled)
        require(all(json.loads(json.dumps(v)) == r[k] for k, v in fresh.items()), f'{s:#x} evidence drift')
        require(r['compiled_frame']['sites'] == r['target_frame']['sites'] and
                r['compiled_frame']['filters'] == r['target_frame']['filters'], 'decoded LSDA')
        m = r['comparison']
        print(hex(s), m['bytes'], 'raw', m['raw_equal_bytes'], 'fields', len(r['fields']),
              'FDE', hex(target['fde']), r.get('baseline_result', ''), r['result'])
    for status in ['equal', 'padding']:
        group = [r for r in rows if r['result'] == status]
        print(status, len(group), sum(r['comparison']['bytes'] for r in group), 'text bytes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', action='store_true', help='read the output of rebuild.py')
    parser.add_argument('--write', action='store_true', help='refresh from those outputs')
    args = parser.parse_args()
    target = u.load_target()
    print('RE-010 node #115', u.SHA256)
    data = measure(target) if args.objects or args.write else json.loads(REPORT.read_text(encoding="utf-8"))
    text = json.dumps(data, indent=1, sort_keys=True) + '\n'
    verify(target, json.loads(text))
    if args.write:
        REPORT.write_text(text, encoding="utf-8")
    else:
        require(text == REPORT.read_text(encoding="utf-8"), 'frames.json drift')
