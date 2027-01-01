#!/usr/bin/env python3
"""The TCP codec sampler 0x47855c0 of node #115 without compiler flags: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record,
exception table and direct branches. --rebuild also builds the recorder crate in one codegen unit and requires the other
code that one-unit.json records. Nothing is linked or run.
"""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require, uc, START = closure.require, closure.uc, 0x47855c0
ONE_UNIT = []


def sampler_of(folder):
    """Size and code digest of `sample` in a build; relocation fields are zero in the object."""
    found = set()
    for path in sorted(p for p in Path(folder).rglob('*.o') if 'no-opt' not in p.name):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        obj = uc.Object(data)
        for names, sec, offset, size in obj.functions():
            if 'sample' in names:
                found.add((size, hashlib.sha256(bytes(obj.body(sec, offset, size)[0])).hexdigest()))
    require(len(found) == 1, f'{len(found)} functions named sample')
    return dict(zip(('bytes', 'sha256'), found.pop()))


def program(out, env):
    one = closure.cargo(HERE / 'harness', out / 'one', env, '--config', 'profile.release.package.recorder.codegen-units=1')
    units = closure.cargo(HERE / 'harness', out / 'units', env)
    ONE_UNIT.append({'16 units': sampler_of(units), 'one unit': sampler_of(one)})
    return [units]


def main():
    code = closure.main(HERE, 'transport', {START: 'program'}, {'program': program})
    path = HERE / 'one-unit.json'
    if ONE_UNIT:
        require(all(s == ONE_UNIT[0] for s in ONE_UNIT), 'the two rebuilds differ')
        if '--write' in sys.argv:
            path.write_text(json.dumps(ONE_UNIT[0], indent=1, sort_keys=True) + '\n')
        require(json.loads(path.read_text()) == ONE_UNIT[0], 'the builds give other code than one-unit.json')
        print('rebuilt control equals one-unit.json')
    row = json.loads(path.read_text())
    require(row['16 units']['bytes'] == row['one unit']['bytes'] == 1098, 'control: size')
    require(row['16 units']['sha256'] != row['one unit']['sha256'], 'control: the same code')
    print('recorder crate in one unit: also 1098 bytes, but other code')
    return code


if __name__ == '__main__':
    sys.exit(main())
