"""Check which clone the matched PoolClient drops actually call."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
from pool import HERE, SHA, SITES, controls, inspect, load


def replay(run):
    with ExitStack() as stack:
        defs = load(stack, Path('work/hyper-pool-tx-115')/run)
        parent, = [pair for name, pairs in defs.items() if 'ptr85drop_in_place$LT$hyper..client..client..PoolClient' in name
                   for pair in pairs if pair[1]['st_size'] == 170]
        roots = json.loads((HERE/'records.json').read_bytes())
        if not (roots['target_sha256'] == SHA):
            raise AssertionError()
        rows = []
        for original in roots['records']:
            a = original['start']
            body, row = inspect(*parent, SITES[a][0])
            if not (row['relocation_qualified']):
                raise AssertionError()
            refs = [r for r in row['relocations'] if r['offset'] in (97, 152)]
            if not (len(refs) == 2 and all(int(r['destination'], 16) == a for r in refs)):
                raise AssertionError()
            if not (body[96] == 233 and body[151] == 232):
                raise AssertionError()
            clone, = {r['symbol'] for r in refs}
            if not (clone != original['symbol']):
                raise AssertionError()
            if not (clone.split('.llvm.')[0] == original['symbol'].split('.llvm.')[0]):
                raise AssertionError()
            pair, = defs[clone]
            other, control = inspect(*pair, a)
            if not (control['extent_mismatch'] and len(other) == 283):
                raise AssertionError()
            rows.append(dict(row, body=body.hex(), controls=controls(row, body),
                             linked_clone=dict(control, body=other.hex())))
        return dict(target_sha256=SHA, callers=rows)


if __name__ == '__main__':
    result = replay('a')
    if not (result == replay('b')):
        raise AssertionError()
    out = HERE/'parents.json'
    payload = (json.dumps(result, indent=2)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        out.write_bytes(payload)
    else:
        if not (not sys.argv[1:] and payload == out.read_bytes()):
            raise AssertionError()
    for r in result['callers']:
        print(hex(r['start']), r['raw_equal_bytes'], r['equal_non_relocation_bytes'], r['linked_clone']['source_length'])
