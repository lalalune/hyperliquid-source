#!/usr/bin/env python3
"""Build the harness of RE-001-i3929-pretty-cme-row and keep the unwind record that its object has for 0x5b06790. See README.md.

  build.py            build and require compiled.jsonl to be reproduced
  build.py --write    write it (maintainer step)

The build is the text of verify.py of that packet up to the extraction, with an empty registry. Nothing is fetched or run. New code, MIT.
"""
import importlib.util
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('staking_last_build', HERE.parent / 'RE-002-i11364-unwind-sweep-staking-last/build.py')
last = importlib.util.module_from_spec(spec)
spec.loader.exec_module(last)
SOURCE = HERE.parent / 'RE-001-i3929-pretty-cme-row/verify.py'
START = 0x5b06790


def objects():
    text = SOURCE.read_text()
    first, cut, _ = text.partition('from map_probe_symbols import')
    plain = 'windows = [w for w in load_registry(".")["windows"] if w["target"] == "node115"]'
    last.require(bool(cut) and first.count(plain) == 1 and first.count('["obj_functions"]') == 1, 'the build part of the harness packet')
    found, here = [], Path.cwd()
    space = {'__name__': 'harness', '__file__': str(SOURCE), 'keep': found.append}
    first = first.replace(plain, 'windows = []').replace('["obj_functions"]', '["obj_functions"]\nplain, extract = extract, lambda obj, name: (keep(obj.read_bytes()), plain(obj, name))[1]')
    argv, sys.argv = sys.argv, [str(SOURCE)]
    os.chdir(last.ROOT)
    try:
        exec(compile(first, str(SOURCE), 'exec'), space)
    finally:
        os.chdir(here)
        sys.argv = argv
    return [last.uc.Object(o) for o in found]


def main():
    if sys.argv[1:] not in ([], ['--write']):
        raise SystemExit(__doc__)
    row = last.record(objects(), last.uc.load_target(), START, 'cme')
    line = json.dumps(row, separators=(',', ':')) + '\n'
    if '--write' in sys.argv:
        (HERE / 'compiled.jsonl').write_text(line)
    last.require((HERE / 'compiled.jsonl').read_text() == line, 'compiled.jsonl is not reproduced')
    print('built 1 harness; reproduced compiled.jsonl')


if __name__ == '__main__':
    main()
