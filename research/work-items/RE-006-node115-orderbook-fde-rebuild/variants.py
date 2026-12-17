#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exploratory: rebuild the packet once per source variant and diff one target FDE.

Usage from the repo root:
    python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/variants.py VARIANTS.json [NAME ...]
VARIANTS.json (in this directory) holds {"addr": hex, "variants": [[name, [[old, new], ...]], ...]}
and optionally "file" (pool source to edit, default lib_jem.rs) and "insert": {"after": anchor,
"module": file in this directory}, which inserts that module source once after the anchor first.
Each old string must occur exactly once in the edited pool source; the edited copy is built in a temporary
directory and census.diff(addr) is run on it. Prints one line per variant: built size and
changed normalized lines (registers kept, rip-relative operands and call targets masked).
Variant names given after VARIANTS.json also print their full diff.
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census  # noqa: E402


def main(argv):
    doc = json.loads((HERE / argv[0]).read_text())
    addr = int(doc['addr'], 16)
    pool = doc.get('file', 'lib_jem.rs')
    base = (HERE / pool).read_text()
    ins = doc.get('insert')
    if ins:
        if base.count(ins['after']) != 1:
            raise SystemExit('insert anchor not unique')
        base = base.replace(ins['after'], ins['after'] + (HERE / ins['module']).read_text())
    for name, reps in doc['variants']:
        src = base
        for old, new in reps:
            if src.count(old) != 1:
                raise SystemExit(f'{name}: replacement source not unique: {old[:60]!r}')
            src = src.replace(old, new)
        with tempfile.TemporaryDirectory() as d:
            for f in ('stubs.rs', 'lib_jem.rs', 'lib_pie.rs', 'candidates.json'):
                if (HERE / f).is_file():
                    shutil.copy(HERE / f, Path(d) / f)
            (Path(d) / pool).write_text(src)
            census.HERE = Path(d)
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    census.diff(addr)
                first = out.getvalue().splitlines()[0]
                built = first.split(' B, built ')[1].split(' ', 1)[1]
                print(f'variant={name}: built {built}')
                if name in argv[1:]:
                    print(out.getvalue())
            except SystemExit as e:
                print(f'variant={name}: build failed: {str(e)[-200:]}')
            finally:
                census.HERE = HERE


if __name__ == '__main__':
    main(sys.argv[1:])
