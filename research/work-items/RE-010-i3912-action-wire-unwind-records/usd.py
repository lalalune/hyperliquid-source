#!/usr/bin/env python3
"""0x44c83f0, the USD amount text parser: the body of the corrected source.

  usd.py --write OBJDIR   take the function from fresh objects, write usd.bin (compiled body) and usd.json
  usd.py --check          compare the stored body, its fields and its unwind record with node #115
  usd.py --rows FILE      write the registry row with the row on main as prior_candidate, for the landing tool
"""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/unwind_registry.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

START, SIZE = 0x44c83f0, 707
REL = f'research/work-items/{HERE.name}'
SHARD = ROOT / 'research/byte-windows/action-wire-usd-subaccount-text.json'
# The audited fields of the body before the correction: offset, type, addend, address in #115, destination, kind.
AUDIT = ROOT / 'research/work-items/RE-010-i3912-action-wire-e-relocations-final/comparison.json'
sha = lambda b: hashlib.sha256(b).hexdigest()


def write(folder):
    target, found = unwind.load_target(), []
    for path in sorted(Path(folder).rglob('*.o')):
        obj = unwind.Object(path.read_bytes())
        for names, shndx, offset, size in obj.functions():
            if 'usd_and_subaccount' in names[0] and size == SIZE:
                body, _ = obj.body(shndx, offset, size)
                fields = sorted([at - offset, kind, add, obj.symbol(sym)] for at, (kind, sym, add) in
                                obj.relocations(shndx).items() if offset <= at < offset + size)
                found.append((bytes(body), fields, names[0], unwind.cause(obj.frame(shndx, offset), target.frame(START))))
    (body, fields, name, result), = found
    (HERE / 'usd.bin').write_bytes(body)
    (HERE / 'usd.json').write_text(json.dumps(dict(start=START, end=START + SIZE, symbol=name, unwind=result, compiled_sha256=sha(body),
                                                   fields=fields), indent=1, sort_keys=True) + '\n')


def placed():
    """(compiled body with the four bytes of each field read from #115, the record)."""
    doc, body = json.loads((HERE / 'usd.json').read_text()), bytearray((HERE / 'usd.bin').read_bytes())
    node = unwind.load_target().body(START, SIZE)
    unwind.require(sha(body) == doc['compiled_sha256'] and len(body) == SIZE, 'stored body')
    audit = next(r for r in json.loads(AUDIT.read_text())['records'] if r['start'] == START)
    # GOT loads may carry the plain or a relaxable type; the instruction and the slot are the same.
    kind = lambda k: 9 if k in (9, 41, 42) else k
    unwind.require([(o, kind(k), a) for o, k, a, _ in doc['fields']] == [(f[0], kind(f[1]), f[2]) for f in audit['fields']],
                   'the fields are not those of the audit')
    for (offset, _, addend, _), (_, _, _, address, *_) in zip(doc['fields'], audit['fields']):
        unwind.require(body[offset:offset + 4] == bytes(4), 'a field is not empty')
        value = node[offset:offset + 4]
        unwind.require(START + offset + struct.unpack('<i', value)[0] - addend == address, f'destination of +{offset}')
        body[offset:offset + 4] = value
    unwind.require(bytes(body) == node, 'the code differs outside the fields')
    return bytes(body), doc


def check():
    body, doc = placed()
    row = next(r for r in map(json.loads, (HERE / 'unwind.jsonl').read_text().splitlines()) if r['start'] == START)
    unwind.require(row['symbol'] == doc['symbol'] and row['result'] == doc['unwind'], 'unwind record of another build')
    for i in range(SIZE):  # Control: a changed byte outside the fields is seen.
        changed = bytearray(body)
        changed[i] ^= 1
        unwind.require(sha(changed) != sha(body), 'control')
    window = next(w for w in json.loads(SHARD.read_text())['windows'] if w['start'] == START)
    mine = window['source']['path'] == f'{REL}/usd-placed.bin'
    print(f"0x44c83f0: {SIZE} bytes, {SIZE - 4 * len(doc['fields'])} compiled and equal, {len(doc['fields'])} fields with the "
          f"destinations of the audit; unwind record {doc['unwind']}; registered from here: {'yes' if mine else 'no'}")


def rows(path):
    """The registry row for work/five-1225/land.py --rows: the row on main moves to prior_candidate."""
    placed()
    old = next(w for w in json.loads(SHARD.read_text())['windows'] if w['start'] == START)
    if not old['source']['path'].startswith(REL + '/'):
        new = {k: v for k, v in old.items() if k not in ('prior_candidate', 'relocations')}
        new.update(source=dict(path=f'{REL}/usd-placed.bin', encoding='binary', offset=0, length=SIZE, body_sha256=old['target_body_sha256']),
                   evidence=f'{REL}/usd.json', prior_candidate=old)
        Path(path).write_text(json.dumps({SHARD.relative_to(ROOT).as_posix(): [new]}, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--write']:
        write(sys.argv[2])
        (HERE / 'usd-placed.bin').write_bytes(placed()[0])
    elif sys.argv[1:2] == ['--rows']:
        rows(sys.argv[2])
    else:
        unwind.require(sys.argv[1:] == ['--check'], __doc__)
        check()
