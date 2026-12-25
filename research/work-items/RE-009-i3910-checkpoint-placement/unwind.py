"""RE-009 #3910. Independently check one Rust object with the #11364 parser."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from capture import check, one

sys.path.insert(0, str(Path('tools').resolve()))
import unwind_compare_115 as uc

HERE = Path(__file__).resolve().parent


def records(data):
    src = json.loads((HERE / 'object.json').read_text())['functions']
    rows = json.loads((HERE / 'comparison.json').read_text())['records']
    obj = uc.Object(data)
    target = uc.load_target()
    results = {}
    for row in rows:
        v = row['start']
        role = row['role']
        record = src[role]
        names, sh, off, length = one(x for x in obj.functions() if record['symbol'] in x[0])
        check(off == 0 and v + length == row['end'] and sh == record['section'], 'STT_FUNC')
        raw, fields = obj.body(sh, off, length)
        check(sha256(raw).hexdigest() == row['source_sha256'], 'unplaced source changed')
        check(uc.same_code(raw, fields, target.body(v, length)), 'code outside ELF fields')
        a, b = obj.frame(sh, off), target.frame(v)
        check(not uc.differences(a, b), 'unwind comparison ' + role)
        check(a['sites'] == b['sites'] and a['filters'] == b['filters'], 'LSDA interpretation')
        # Same digest convention as tools/unwind_registry.py, independently
        # computed on the object instead of consuming a previous ledger.
        key = sha256(repr([a[k] for k in uc.FIELDS]).encode()).hexdigest()[:16]
        result = dict(result='equal', record=key, fde_bytes=16+len(a['cfa']),
                      lsda_bytes=len(a['lsda'] or b''), symbol=record['symbol'],
                      evidence='research/work-items/RE-009-i3910-checkpoint-placement/unwind.json')
        if '--registry' in sys.argv:
            import unwind_registry
            unwind_registry.validate_unwind_record(result, v, target)
        results[hex(v)] = result
        print(hex(v), role, result['result'], key, 'FDE', result['fde_bytes'],
              'LSDA', result['lsda_bytes'], 'sites', len(a['sites'] or []))
    return results


if __name__ == '__main__':
    buf = Path(sys.argv[1]).read_bytes()
    print('CGU object', len(buf), sha256(buf).hexdigest())
    verdicts = records(buf)
    if '--write' in sys.argv:
        (HERE / 'unwind.json').write_text(json.dumps(verdicts, indent=2, sort_keys=True) + '\n')
    else:
        check(verdicts == json.loads((HERE / 'unwind.json').read_text()), 'unwind output changed')
