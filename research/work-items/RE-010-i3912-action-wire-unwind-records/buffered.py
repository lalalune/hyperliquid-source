"""#3912. Check the four matching bodies missing from the 7bcf21c3e81 unwind comparison."""
import argparse
from collections import Counter
import json
from pathlib import Path
import records

from unwind_compare_115 import Object, require, same_code, SHA256
from unwind_registry import compiled_frame, frame_sizes

# Directory under the scratch root, archived unplaced code, fixed bytes.
CASES = {
    0x20f00b0: ('ms4/directfresh/objects', 'RE-010-node115-multisig-payload-20f00b0/bodies.bin', 4166),
    0x3bee640: ('oid3912/delayed', 'RE-010-i3912-delayed-action-3bee640-115/bodies.bin', 1151),
    0x421ad40: ('oid3912/fresh/projected', 'RE-010-i3912-oid-or-cloid-json-115/object.bin', 463),
    0x421af50: ('oid3912/fresh/derive', 'RE-008-i3912-oid-or-cloid-rmp-421af50-115/bodies.bin', 446),
}


def extract(node, root, start):
    directory, source, fixed = CASES[start]
    code = (records.HERE.parent / source).read_bytes()
    size = node.ends[start] - start
    require(len(code) == size, 'archived extent')
    target = node.body(start, start + size)
    found = []
    for path in sorted((root / directory).rglob('*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or code not in data:
            continue
        obj = Object(data)
        for names, section, offset, length in obj.functions():
            if length != size:
                continue
            body, fields = obj.body(section, offset, length)
            if body != code:
                continue
            require(sum(width for _, width in fields) == size - fixed, 'relocation extent')
            require(same_code(body, fields, target) and obj.relaxed(section, offset, body, target), 'object code')
            frame = obj.frame(section, offset)
            require(records.unwind.differences(frame, node.unwind.frame(start)) == [], 'compiled frame')
            found.append(records.record(obj, names[0], section, offset, start, fixed, 'equal', directory))
    require(len(found) == 1, f'{start:#x} has {len(found)} matching objects')
    return found[0]


def compare(node, row):
    start = row['start']
    require(row['step'] == CASES[start][0] and row['literal'] == CASES[start][2], 'build and fixed bytes')
    require(records.verdict(node, row) == row['result'] == 'equal', 'frame and placement')
    frame = compiled_frame(row)
    fde, table = frame_sizes(frame)
    for field, offset in [('fde', 12), ('fde', -1), ('cie', -4), ('lsda', 3)]:
        if row[field] is None:
            continue
        corrupt = bytearray.fromhex(row[field])
        corrupt[offset] ^= 1
        try:
            match = records.verdict(node, dict(row, **{field: corrupt.hex()})) == 'equal'
        except (ValueError, IndexError):
            match = False
        require(not match, f'{start:#x} changed {field}')
    print(hex(start), frame['range'], row['literal'], fde, table, 'equal')
    return fde, table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects is not None, 'writing requires fresh objects')
    node = records.close.Node()
    print('Static Linux x86-64 node #115', SHA256)
    rows = {row['start']: row for row in records.stored()}
    print('start code fixed FDE LSDA result')
    totals = Counter()
    for start in CASES:
        if args.objects:
            row = extract(node, args.objects, start)
            if start in rows:
                require(compiled_frame(row) == compiled_frame(rows[start]), 'changed object frame')
            elif args.write:
                rows[start] = row
            require(start in rows and records.verdict(node, row) == 'equal', 'fresh object placement')
        fde, table = compare(node, rows[start])
        totals.update(fde=fde, lsda=table, mutations=3 + bool(table))
    if args.write:
        records.OWN.write_text(''.join(json.dumps(rows[s], sort_keys=True, separators=(',', ':')) + '\n'
                                       for s in sorted(rows)))
    print('FDE bytes', totals['fde'], 'LSDA bytes', totals['lsda'], 'mutations rejected', totals['mutations'])
    states = records.close.unwind_states(node)
    require(all(states.get(s) == 'equal' for s in CASES), 'ledger import')
    scope = records.close.scope()
    missing = sorted(s for s in scope if states.get(s) != 'equal')
    print('Exact unwind records', len(scope) - len(missing), 'of', len(scope))
    print('Remaining', *(hex(s) for s in missing))


if __name__ == '__main__':
    main()
