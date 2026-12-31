"""Check records.json and added.json against node #115 (read as data, never executed). No compiler is needed.

  verify.py                      check every record, write nothing
  verify.py --self-test          also run the corruption controls
  verify.py --table              rewrite differences.tsv
  verify.py --record NAME=FOLDER ...   compare compiled objects (every *.o below FOLDER) and replace the records of NAME
                                 NAME:0xADDR,...=FOLDER takes only these windows, when several have the same code
"""
import copy
import collections
import hashlib
import json
import sys

sys.dont_write_bytecode = True
import refs  # noqa: E402
from refs import HERE, ROOT, SAME, require  # noqa: E402

RECORDS, TABLE = HERE / 'records.json', HERE / 'differences.tsv'
# The byte-window registry pins records.json, so windows added after it are recorded here.
ADDED = HERE / 'added.json'
# Records of later harnesses stay in their packets; a window takes the record with the most equal fields.
LATER = [HERE / 'later.json', HERE.parent / 'RE-009-i3910-storage-checkpoint-group/records.json']
ERROR, BODY = 0x16940b0, HERE / 'error-display.bin'


def check(target, record):
    """Recompute a record: its code, every destination and every class."""
    start = int(record['start'], 16)
    fde = target.elf.fdes.get(start)
    require(fde and fde['end'] - start == record['bytes'], f'{start:#x}: not a function of this size')
    fields = record['fields']
    offsets = [f['offset'] for f in fields]
    require(offsets == sorted(set(offsets)) and all(b - a >= 4 for a, b in zip(offsets, offsets[1:])), 'field order')
    code = refs.raw_equal.closure.masked(target.elf.body(start, record['bytes']), [(o, 4) for o in offsets])
    require(hashlib.sha256(code).hexdigest() == record['sha256'], f'{start:#x}: code differs outside the fields')
    for f in fields:
        to, imported = target.destination(start, f['offset'], f['kind'], f['delta'])
        require((imported or hex(to)) == f['to'], f"{start:#x}+{f['offset']:#x}: destination")
        have = refs.judge(target, start, f)
        require(have == f['class'], f"{start:#x}+{f['offset']:#x}: {f['class']} recorded, {have} found")


def recorded():
    return json.loads(RECORDS.read_text()) + json.loads(ADDED.read_text())


def write(rows):
    pinned = {r['start'] for r in json.loads(RECORDS.read_text())}
    for path, part in ((RECORDS, [r for r in rows if r['start'] in pinned]),
                       (ADDED, [r for r in rows if r['start'] not in pinned])):
        path.write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':'), sort_keys=True) for r in part) + '\n]\n')


def current():
    """One record per window of records.json and added.json: from there or from a later harness."""
    rows = recorded()
    require(len({r['start'] for r in rows}) == len(rows), 'window recorded twice')
    wanted = {r['start'] for r in rows}
    return refs.best(rows + [r for path in LATER for r in json.loads(path.read_text()) if r['start'] in wanted])


def labels():
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    return {w['start']: f"[{w.get('dependency') or w['component']}] {w['label']}"
            for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'}


# Storage when these records were made, since registered under foundation and abci: RE-009-i3910-disputed-owners.
FORMER = {0x14ceaa0, 0x14ceac0, 0x15024a0, 0x15028f0, 0x1505a50, 0x1535fd0,
          0x3ef3790, 0x3ef37b0, 0x430a290, 0x430a2b0, 0x4671620, 0x4671640}


def storage():
    """Starts of the registered first-party storage windows, and of the functions that were filed there."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    return sorted({w['start'] for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115'
                   and w['component'] == 'storage' and not w.get('dependency')} | {0x5a2ee00} | FORMER)


def table(target, records):
    """One line per field that names something else than the compiled code does."""
    names, lines = labels(), ['window\tfield\tclass\tcompiled\tnode_address\tnode']
    for record in records:
        for f in record['fields']:
            if f['class'] in SAME + ('cell',):
                continue
            ref, va = f['compiled'], int(f['to'], 16) if f['to'].startswith('0x') else None
            if 'function' in ref:
                ours = f"{ref['function']} ({ref['size']} B)"
            elif 'location' in ref:
                ours = ':'.join(map(str, ref['location']))
            elif 'data' in ref:
                ours = repr(bytes.fromhex(ref['data'])[:80])
            else:
                ours = json.dumps(ref, sort_keys=True)
            place = target.location(va) if va else None
            if va in target.elf.fdes:
                node = f"{names.get(va, 'unregistered')} ({target.elf.fdes[va]['end'] - va} B)"
            elif place:
                node = ':'.join(map(str, place))
            else:
                node = f"{target.section(va)} {target.read(va, 60)!r}" if va else ''
            lines.append('\t'.join([record['start'], hex(f['offset']), f['class'], ours, f['to'], node]))
    return '\n'.join(lines) + '\n'


def summary(records):
    count = collections.Counter(f['class'] for r in records for f in r['fields'])
    clean = [r for r in records if all(f['class'] in SAME for f in r['fields'])]
    return (f"{len(records)} windows, {sum(r['bytes'] for r in records)} B, {sum(count.values())} fields: "
            + ', '.join(f'{count[k]} {k}' for k in (*SAME, 'cell', 'position', 'callees', 'other'))
            + f"; every reference equal in {len(clean)} windows, {sum(r['bytes'] for r in clean)} B")


def controls(target, records):
    """Every damaged record must be refused."""
    def pick(test):
        return next((r, i) for r in records for i, f in enumerate(r['fields']) if test(f))

    cases = {
        'destination of a call': (lambda f: f['class'] == 'code', lambda r, f: f.update(to=hex(int(f['to'], 16) + 16))),
        'swapped class': (lambda f: f['class'] == 'other' and 'function' in f['compiled'],
                          lambda r, f: f.update({'class': 'code'})),
        'constant text': (lambda f: f['class'] == 'data' and not f['compiled']['pointers'],
                          lambda r, f: f['compiled'].update(data='ff' + f['compiled']['data'][2:])),
        'jump table arm': (lambda f: 'arms' in f['compiled'], lambda r, f: f['compiled']['arms'].reverse()),
        'name table': (lambda f: 'texts' in f['compiled'], lambda r, f: f['compiled']['texts'].reverse()),
        'source line': (lambda f: f['class'] == 'location', lambda r, f: f['compiled']['location'].__setitem__(1, 1)),
        'import name': (lambda f: f['class'] == 'symbol', lambda r, f: f['compiled'].update(undefined='missing')),
        'callee code': (lambda f: f['class'] == 'code', lambda r, f: f['compiled'].update(sha256='0' * 64)),
        'window code': (lambda f: True, lambda r, f: r.update(sha256='0' * 64)),
        'dropped field': (lambda f: f['class'] == 'code', lambda r, f: r['fields'].remove(f)),
        'operand delta': (lambda f: f['class'] == 'data', lambda r, f: f.update(delta=f['delta'] + 1)),
    }
    for name, (test, damage) in cases.items():
        record, i = pick(test)
        bad = copy.deepcopy(record)
        damage(bad, bad['fields'][i])
        try:
            check(target, bad)
        except (ValueError, SystemExit, AssertionError):
            continue
        raise SystemExit(f'control accepted: {name}')
    return len(cases)


def main(args):
    target = refs.Target()
    if args[:1] == ['--record']:
        wanted = storage()
        rows, library = recorded(), refs.placer.library()
        for spec in args[1:]:
            name, folder = spec.split('=', 1)
            name, _, only = name.partition(':')
            starts = [int(a, 16) for a in only.split(',')] if only else wanted
            new = [dict(r, harness=name) for r in refs.windows(folder, target, starts, library)]
            print(name, sorted({r['start'] for r in new}))
            rows = [r for r in rows if r['harness'] != name] + new
        for row in rows:
            body = row.pop('body', None)
            if body and int(row['start'], 16) == ERROR and all(f['class'] in SAME for f in row['fields']):
                BODY.write_bytes(bytes.fromhex(body))
        write(refs.best(rows))
    records = current()
    for record in records:
        check(target, record)
    error = next(r for r in records if int(r['start'], 16) == ERROR)
    require(all(f['class'] in SAME for f in error['fields']), 'reader error text')
    require(BODY.read_bytes() == target.elf.body(ERROR, error['bytes']), BODY.name)
    print('PASS', summary(records))
    if args == ['--table']:
        TABLE.write_text(table(target, records))
    if args == ['--self-test']:
        print(f'{controls(target, records)} damaged records refused')


if __name__ == '__main__':
    main(sys.argv[1:])
