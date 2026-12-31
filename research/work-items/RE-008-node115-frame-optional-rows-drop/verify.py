"""RE-008 #3926. Rebuild drop_in_place of the Frame variant with an optional rows Arc and compare #115 0x4f34aa0 and 0x57e44e0."""
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-008-node115-consensus-identity-batch-15'
spec = importlib.util.spec_from_file_location('counted_ends', BASE / 'verify.py')
ends = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ends)
from verify import Target, SHA, ROOT, check, sha

SIZE = 148
STARTS = [0x4f34aa0, 0x57e44e0]
EDGES = [ends.arc(ends.BODY), ends.arc(ends.ROWS), ends.arc(ends.BUFFER), ends.arc(ends.ROWS), ends.UNWIND, ends.PANIC]
PATTERN = re.escape('drop_in_place$LT$messages..Frame2$GT$17h')
USERS = {0x4f34aa0: [0x4fba28c, 0x4fba2db], 0x57e44e0: [0x4e498f7, 0x4e49922, 0x4e49937, 0x57d8f3c]}
WITNESS = ('senders', 'Arc<Chan<Frame>>::drop_slow', r'Arc\$LT\$T\$C\$A\$GT\$9drop_slow', 0x5a8ddf0, 403,
           [ends.arc(ends.BODY), ends.arc(ends.ROWS), ends.pop(0x581a100), ends.arc(ends.BUFFER), ends.FREE, ends.FREE,
            ends.arc(ends.ROWS), ends.FREE, ends.UNWIND, ends.PANIC])


def names(objects, record):
    """Relocation symbol names of the picked function (the one whose unlinked body is the record's)."""
    found = [[r[3] for r in obj.relocs(index)] for obj in objects for name, kind, index, value, size in obj.syms
             if kind == 2 and size == record['end']-record['start'] and name.startswith(record['symbol'])
             and sha(obj.body(index)) == record['source_body_sha256']]
    check(len({tuple(f) for f in found}) == 1, ('symbol names', record['symbol']))
    return found[0]


def once(target):
    ends.HERE = HERE
    objects = {name: [ends.Object(data) for data in files] for name, files in ends.build().items()}
    records, bodies = [], []
    for start in STARTS:
        record, body = ends.analyze(target, objects['senders'], 'drop Frame2 (Plain(Bytes) | Split(Arc<Body>, Option<Arc<Vec<Row>>>))',
                                    PATTERN, start, SIZE, EDGES)
        records.append(record)
        bodies.append(body)
    check(bodies[0] == bodies[1], 'one body for both copies')
    witness, _ = ends.analyze(target, objects[WITNESS[0]], *WITNESS[1:])
    drop_names, chan_names = names(objects['senders'], records[0]), names(objects[WITNESS[0]], witness)
    check(len(chan_names) == 10 and drop_names[0] == chan_names[0] and drop_names[1] == chan_names[1] == drop_names[3]
          and drop_names[2] == chan_names[3], 'drop_slow symbols are the Body, Rows and Buffer ones of Arc<Chan<Frame>>::drop_slow')
    return records, bodies[0], witness


def main():
    (ROOT / 'work').mkdir(exist_ok=True)
    target = Target()
    got = ends.slots(target)
    records, body, witness = once(target)
    check((records, body, witness) == once(target), 'two fresh builds')
    for callee, sites in USERS.items():
        for at in sites:
            rel = int.from_bytes(target.read('.text', at+1, 4), 'little', signed=True)
            check(target.read('.text', at, 1) in (b'\xe8', b'\xe9') and at+5+rel == callee, ('caller', hex(at)))
    for r in records:
        r |= dict(build='senders', source_offset=0, component='consensus',
                  label=f'Consensus channels: drop Frame2 = Plain(Bytes) | Split(Arc<Body>, Option<Arc<Vec<Row>>>) ({r["start"]:#x})')
    result = dict(target_sha256=SHA, base=str(BASE.relative_to(ROOT)), builds=ends.CHANNELS['senders'],
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / 'source').iterdir())},
                  got=got, direct_calls={hex(k): [hex(a) for a in v] for k, v in USERS.items()},
                  role_witness=dict(start=hex(witness['start']), symbol=witness['symbol']), records=records)
    for name, data in (('records.json', (json.dumps(result, indent=1, sort_keys=True)+'\n').encode()), ('bodies.bin', body)):
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)
    for r in records:
        c = r['comparison']
        print(hex(r['start']), SIZE, 'bytes,', c['raw_equal_bytes'], 'raw,', len(r['relocations']), 'edges')
    print(f'PASS {len(records)} windows, {SIZE*len(records)} B')


if __name__ == '__main__':
    main()
