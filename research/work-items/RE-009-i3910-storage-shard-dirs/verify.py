"""Check 0x23702c0 against node #115 (read as data, never executed).

  verify.py             check records.json, no compiler needed
  verify.py --rebuild   build the harness offline and compare with records.json, then build the source control
  verify.py --write     build and write records.json
"""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'checkpoint_group', HERE.parent / 'RE-009-i3910-storage-checkpoint-group/verify.py')
group = importlib.util.module_from_spec(spec)
spec.loader.exec_module(group)
refs = group.refs
START, RECORDS = 0x23702c0, HERE / 'records.json'


def build(target, library, folder, feature=None):
    group.HERE = HERE  # its build() takes the harness beside this file
    rows = group.compare(target, library, group.build(folder, feature), [START])
    return [dict(r, harness='shard-dirs') for r in rows]


def differing(row):
    return [(hex(f['offset']), f['class']) for f in row['fields'] if f['class'] not in refs.SAME]


def main(args):
    target = refs.Target()
    if args:
        library = refs.placer.library()
        with tempfile.TemporaryDirectory() as folder:
            rows = build(target, library, Path(folder))
            if '--write' in args:
                RECORDS.write_text(json.dumps(rows, indent=1, sort_keys=True) + '\n')
            refs.require(rows == json.loads(RECORDS.read_text()), 'rebuilt records differ')
            control, = build(target, library, Path(folder), 'neg_reference')
            refs.require(differing(control) == [('0x63', 'other')], f'control: {differing(control)}')
            print('rebuilt as recorded; control neg_reference differs at', differing(control))
    row, = json.loads(RECORDS.read_text())
    group.references.check(target, row)
    refs.require(int(row['start'], 16) == START and not differing(row), 'a reference differs')
    bad = json.loads(json.dumps(row, sort_keys=True))
    call = next(f for f in bad['fields'] if f['class'] == 'code')
    call['to'] = hex(int(call['to'], 16) + 16)
    try:
        group.references.check(target, bad)
    except (ValueError, SystemExit, AssertionError):
        pass
    else:
        raise SystemExit('control accepted: moved call')
    print(f"PASS {row['start']}: {row['bytes']} B, {len(row['fields'])} of {len(row['fields'])} references equal")


if __name__ == '__main__':
    main(sys.argv[1:])
