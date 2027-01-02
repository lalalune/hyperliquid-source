#!/usr/bin/env python3
"""Check the kept unwind records and data objects against node #115, without a build. See README.md.

  verify.py           compute results.tsv again from compiled.jsonl, check records.json and data.bin, then refuse changed inputs
  verify.py --write   write results.tsv

tools/unwind_registry.py reads results.tsv. The checks of the data objects are those of RE-002-node115-data-objects-rerun. Nothing is run. New code, MIT.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as registry  # noqa: E402

spec = importlib.util.spec_from_file_location('rerun_verify', HERE.parent / 'RE-002-node115-data-objects-rerun/verify.py')
data = importlib.util.module_from_spec(spec)
spec.loader.exec_module(data)
uc, require = registry.uc, registry.require
SOURCES = {'link': 'RE-001-node115-staking-link-confirm/harness', 'vote': 'RE-001-node115-staking-l1-vote/harness', 'writers': 'RE-008-node115-agy-staking-batch1/harness'}
END = bytes(4)


def compiled():
    return [json.loads(line) for line in (HERE / 'compiled.jsonl').read_text().splitlines()]


def verdict(row, target):
    """`padding` only if the record is equal once the last four zero bytes of our frame program are left out: LLVM fills up the last FDE of an object."""
    ours, node = registry.compiled_frame(row), target.frame(row['start'])
    digest = registry.frame_digest(ours)
    if digest == registry.frame_digest(node):
        return 'equal', digest
    if ours['cfa'].endswith(END) and registry.frame_digest({**ours, 'cfa': ours['cfa'][:-4]}) == registry.frame_digest(node):
        return 'padding', digest
    return 'differs', digest


def table(rows, target):
    assert len({r['start'] for r in rows}) == len(rows), 'duplicate table start'
    out = 'start\tresult\trecord\tsource\n'
    for row in rows:
        result, digest = verdict(row, target)
        out += f"{row['start']:#x}\t{result}\t{digest}\t{SOURCES[row['build']]}\n"
    return out


def unwind_controls(rows, target):
    """One changed bit in the frame program, the range or the exception table is no longer equal or padding."""
    refused = 0
    for row in rows:
        for key, at in (('fde', 24), ('fde', 2 * 30), ('lsda', 11)):
            if row[key]:
                bad = {**row, key: row[key][:at] + f'{int(row[key][at], 16) ^ 1:x}' + row[key][at + 1:]}
                try:
                    result = verdict(bad, target)[0]
                except ValueError:
                    result = 'differs'
                require(result == 'differs', f"{row['start']:#x}: a changed {key} is accepted")
                refused += 1
    return refused


def data_controls(doc, blob, node, rel):
    """Changed bytes, address, size, section, reference and slot are refused, and a jump-table cell that is off by one."""
    def rehash(b):
        return {**doc, 'data_sha256': hashlib.sha256(b).hexdigest(), 'records': [
            {**r, 'sha256': hashlib.sha256(b[r['offset']:r['offset'] + r['size']]).hexdigest()} for r in doc['records']]}
    changes = []
    for i, r in enumerate(doc['records']):
        flipped = bytearray(blob)
        flipped[r['offset']] ^= 1
        changes.append((rehash(flipped), bytes(flipped)))
        for edit in (dict(address=r['address'] + 4), dict(size=r['size'] - 1), dict(section='.text'), dict(reached_by=doc['records'][i - 1]['reached_by']),
                     dict(relocations=[{'offset': 0, 'kind': 8, 'addend': r['address']}])):
            changed = copy.deepcopy(doc)
            changed['records'][i].update(edit)
            changes.append((changed, blob))
    for changed, body in changes:
        try:
            data.check(changed, body, node, rel, decode=False)
        except SystemExit:
            continue
        raise SystemExit('FAIL: a changed data record was accepted')
    return len(changes)


def main(argv):
    target, rows = uc.load_target(), compiled()
    text = table(rows, target)
    if argv == ['--write']:
        (HERE / 'results.tsv').write_text(text)
    require(text == (HERE / 'results.tsv').read_text(), 'results.tsv follows from compiled.jsonl')
    print(text, end='')
    print('changed unwind records refused', unwind_controls(rows, target))
    node = data.Node()
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'data.bin').read_bytes()
    rel = node.relocations()
    counts = data.check(doc, blob, node, rel)
    results = json.loads((HERE / 'results.json').read_text())
    require((results['records'], results['bytes'], results['pointer_slots']) == (counts['objects'], counts['bytes'], counts['slots']), 'results.json')
    for r in doc['records']:
        print(f"{r['address']:#x} {r['size']} bytes equal, {r['kind']}, read by {r['reached_by']['function']:#x}")
    for r in results['equal_texts_not_registered']:
        print(f"{r['address']:#x} {r['size']} bytes: text of the harness, not registered")
    print('changed data records refused', data_controls(doc, blob, node, rel))


if __name__ == '__main__':
    main(sys.argv[1:])
