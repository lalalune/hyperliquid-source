#!/usr/bin/env python3
"""Check every data record of this packet against node #115, with the checks of RE-002-node115-data-objects-rerun/verify.py.

No build is needed; the node is only read. The controls of that file change a pointer slot; the objects here have none, so the controls
below change the bytes, the address, the size, the section and the reference instead, and add a slot.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun_verify', HERE.parent / 'RE-002-node115-data-objects-rerun/verify.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.HERE = HERE
check, Node = checks.check, checks.Node


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def controls(doc, blob, node, rel):
    """Changed inputs must be refused. Returns the number of refused changes."""
    first = doc['records'][0]
    flipped = bytearray(blob)
    flipped[first['offset']] ^= 1
    rehashed = {**doc, 'data_sha256': hashlib.sha256(flipped).hexdigest(), 'records': [
        {**r, 'sha256': hashlib.sha256(flipped[r['offset']:r['offset'] + r['size']]).hexdigest()} for r in doc['records']]}
    changes = [('byte', rehashed, bytes(flipped))]
    for label, edit in (('address', dict(address=first['address'] + 4)), ('size', dict(size=first['size'] - 1)), ('section', dict(section='.text')),
                        ('reference', dict(reached_by=doc['records'][1]['reached_by'])),
                        ('slot', dict(relocations=[{'offset': 0, 'kind': 8, 'addend': first['address']}]))):
        changed = copy.deepcopy(doc)
        changed['records'][0].update(edit)
        changes.append((label, changed, blob))
    for label, changed, data in changes:
        try:
            check(changed, data, node, rel, decode=False)
        except SystemExit:
            continue
        raise SystemExit(f'FAIL: control "{label}" was accepted')
    return len(changes)


def main():
    node = Node()
    doc, blob = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204), (HERE / 'data.bin').read_bytes()
    rel = node.relocations()
    counts = check(doc, blob, node, rel)
    results = json.loads((HERE / 'results.json').read_text())
    checks.require((results['records'], results['bytes'], results['pointer_slots']) == (counts['objects'], counts['bytes'], counts['slots']), 'results.json')
    print('OK', json.dumps(counts))
    print('controls refused', controls(doc, blob, node, rel), 'of 6')


if __name__ == '__main__':
    main()
