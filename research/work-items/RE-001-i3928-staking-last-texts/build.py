#!/usr/bin/env python3
"""Two error and name texts that matched functions of staking read, from the objects of the matches. See README.md.

  build.py            build the two harnesses, extract, and require records.json and data.bin to be reproduced
  build.py --write    write both files (maintainer step)

The code that builds and follows operands is that of RE-002-i11364-unwind-sweep-staking-last, unchanged. A text counts only if the source of the
harness has it as an ordinary literal. Nothing is fetched and no harness program or node code is run. New code, MIT.
"""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('staking_last_build', HERE.parent / 'RE-002-i11364-unwind-sweep-staking-last/build.py')
last = importlib.util.module_from_spec(spec)
spec.loader.exec_module(last)
require, sha = last.require, last.sha
# address -> (function that reads it, build, source file with the literal)
TEXTS = {0x79d37c: (0x3691520, 'vote', 'RE-001-node115-staking-l1-vote/harness/src/tracker.rs'),
         0x7db46e: (0x469fe90, 'link', 'RE-001-node115-staking-link-confirm/harness/tracker.rs')}


def literal(path, data):
    """The source has the text between double quotes, once or more."""
    return b'"' + data + b'"' in (HERE.parent / path).read_bytes()


def make(base):
    target, records, blob = last.uc.load_target(), [], b''
    for address, (start, name, path) in sorted(TEXTS.items()):
        row, data = last.objects_of(last.build(name, base), target, start, ('staking', None), name)[address]
        require(last.equal(target, address, data), f'{address:#x}: the compiled object equals the node')
        require(literal(path, data), f'{address:#x}: an ordinary literal of the source')
        records.append({**row, 'literal_in': path, 'offset': len(blob), 'sha256': sha(data), 'relocations': []})
        blob += data
    doc = {'target_sha256': sha(target.data), 'data_sha256': sha(blob), 'records': records}
    return {'records.json': (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode(), 'data.bin': blob}


def main(argv):
    with tempfile.TemporaryDirectory(dir=last.ROOT / 'work') as d:
        out = make(Path(d))
    for name, data in out.items():
        if '--write' in argv:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + ' is not reproduced')
    print('built 2 harnesses; reproduced', ' '.join(out))


if __name__ == '__main__':
    main(sys.argv[1:])
