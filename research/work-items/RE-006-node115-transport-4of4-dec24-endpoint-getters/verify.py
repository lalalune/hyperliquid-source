#!/usr/bin/env python3
"""Both endpoint getters of node #115, 0x4785a10 and 0x4781450, from one build without flags: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record,
exception table and direct branches. --rebuild also builds the crate with public modules and requires the size of the
compression getter that exported.json records. Nothing is linked or run.
"""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24'))
import closure  # noqa: E402

require, uc, START = closure.require, closure.uc, 0x4785a10
WINDOWS = {START: 'program', 0x4781450: 'program'}
EXPORTED = []


def getter_of(folder):
    """Size and code digest of `Compression::get` in a build; relocation fields are zero in the object."""
    found = set()
    for path in sorted(p for p in Path(folder).rglob('*.o') if 'no-opt' not in p.name):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        obj = uc.Object(data)
        for names, sec, offset, size in obj.functions():
            if any('lz4_stats11Compression3get' in n for n in names):
                found.add((size, hashlib.sha256(bytes(obj.body(sec, offset, size)[0])).hexdigest()))
    require(len(found) == 1, f'{len(found)} compression getters')
    return dict(zip(('bytes', 'sha256'), found.pop()))


def program(out, env):
    EXPORTED.append(getter_of(closure.cargo(HERE / 'harness', out / 'exported', env, '--features', 'exported')))
    return [closure.cargo(HERE / 'harness', out / 'private', env)]


def main():
    code = closure.main(HERE, 'transport', WINDOWS, {'program': program})
    path = HERE / 'exported.json'
    if EXPORTED:
        require(all(s == EXPORTED[0] for s in EXPORTED), 'the two rebuilds differ')
        if '--write' in sys.argv:
            path.write_text(json.dumps(EXPORTED[0], indent=1) + '\n', encoding="utf-8")
        require(json.loads(path.read_text(encoding="utf-8")) == EXPORTED[0], 'the control gives another function than exported.json')
        print('rebuilt control equals exported.json')
    row = json.loads(path.read_text(encoding="utf-8"))
    require(row['bytes'] == 1024, 'control: size')
    print('public modules: the compression getter has 1024 bytes, #115 has 1021')
    return code


if __name__ == '__main__':
    sys.exit(main())
