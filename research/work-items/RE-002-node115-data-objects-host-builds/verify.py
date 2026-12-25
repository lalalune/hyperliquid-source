#!/usr/bin/env python3
"""Check every record of this packet against node #115. No build is needed; the node is only read.

The data objects are checked by RE-002-node115-data-objects-rerun/verify.py; see that file for what is checked and which changed
inputs are refused. The functions of functions.json are compared with tools/byte_progress.py: equal length, and equal bytes outside
the recorded relocation fields.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import byte_progress  # noqa: E402

spec = importlib.util.spec_from_file_location('rerun_verify', HERE.parent / 'RE-002-node115-data-objects-rerun/verify.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.HERE = HERE
check, controls, Node = checks.check, checks.controls, checks.Node


def functions(node, doc=None, blob=None):
    """Return (functions, bytes, raw-equal bytes, relocation fields); raise SystemExit when one differs."""
    doc = doc or json.loads((HERE / 'functions.json').read_text())
    blob = blob or (HERE / 'functions.bin').read_bytes()
    ends, count = dict(node.functions()), [0, 0, 0, 0]
    for f in doc['functions']:
        name, size = f"function {f['start']:#x}", f['end'] - f['start']
        body, target = blob[f['offset']:f['offset'] + size], node.read_text(f['start'], size)
        checks.require(ends.get(f['start']) == f['end'], f'{name} extent')
        checks.require(hashlib.sha256(body).hexdigest() == f['body_sha256'], f'{name} compiled digest')
        checks.require(hashlib.sha256(target).hexdigest() == f['target_sha256'], f'{name} node digest')
        row = byte_progress.compare(body, target, f['relocations'])
        checks.require(row['relocation_qualified'], f'{name} differs outside relocation fields')
        for i, n in enumerate((1, size, sum(a == b for a, b in zip(body, target)), len(f['relocations']))):
            count[i] += n
    return count


if __name__ == '__main__':
    checks.main()
    print('functions %d, bytes %d, raw-equal bytes %d, relocation fields %d' % tuple(functions(Node())))
