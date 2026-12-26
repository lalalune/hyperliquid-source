"""Compare the follow-up records and controls with the node from the original open.tsv snapshot."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

import records


DEPS = 'x86_64-unknown-linux-gnu/release/deps'
BUILDS = {
    'buffered-249cdb8': 'buffered-old',
    'direct-base': f'rematch8base/t/{DEPS}',
    'drop-3551548': 'drop-old',
    'envelope': 'env',
    'hip-local': 'hiplocal/build/release/deps',
    'pretty-vote': 'prettyvote2/link',
    'send-multisig': 'action-wire-115/struct-proof/1',
    'share-box': 'shares-repeat/box/objects',
    'share-vec': 'shares-repeat/vec/objects',
    'user-outcome-full2': f'full2/{DEPS}',
}


def check_objects(node, folder, expected):
    """Require one object per row with the original code and the complete recorded frame."""
    u = records.unwind
    print('step start bytes raw fixed fields object_body_sha256 frame')
    for step, subdir in BUILDS.items():
        todo = {a: r for a, r in expected.items() if r['step'] == step}
        u.require(bool(todo), f'unused build {step}')
        for path in sorted((folder / subdir).rglob('*.o')):
            data = path.read_bytes()
            if data[:4] != b'\x7fELF':
                continue
            obj = u.Object(data)
            for names, section, offset, size in obj.functions():
                for start, row in list(todo.items()):
                    if size != node.ends[start] - start or row['symbol'] not in names:
                        continue
                    body, fields = obj.body(section, offset, size)
                    code = node.unwind.body(start, size)
                    if not u.same_code(body, fields, code) or not obj.relaxed(section, offset, body, code):
                        continue
                    frame = obj.frame(section, offset)
                    result = u.cause(frame, node.unwind.frame(start))
                    fixed = size - sum(width for _, width in fields)
                    made = records.record(obj, row['symbol'], section, offset, start, fixed, result, step)
                    if json.loads(json.dumps(made)) != row:
                        continue
                    raw = sum(x == y for x, y in zip(body, code))
                    print(step, hex(start), size, raw, fixed, len(fields), hashlib.sha256(body).hexdigest(), result)
                    del todo[start]
            if not todo:
                break
        u.require(not todo, f'{step}: missing {list(map(hex, todo))}')


def check():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="work directory of rebuild-followup.sh")
    args = parser.parse_args()
    node = records.close.Node()
    with Path(__file__).with_name('open.tsv').open() as source:
        gaps = {int(r['start'], 16): r for r in csv.DictReader(source, delimiter='\t') if r['result'] == 'none'}
    rows = {r['start']: r for r in records.stored()}
    print('RE-010 #3912 node #115', records.unwind.SHA256)
    if args.objects:
        check_objects(node, args.objects, {a: rows[a] for a in gaps})
    print('start step bytes fixed FDE LSDA verdict')
    count = size = fixed = fdes = tables = controls = 0
    for start, gap in gaps.items():
        if start not in rows:
            print(hex(start), 'open')
            continue
        row = rows[start]
        length = node.ends[start] - start
        fde, table = len(bytes.fromhex(row['fde'])), len(bytes.fromhex(row['lsda']))
        result = records.verdict(node, row)
        records.unwind.require(length == int(gap['bytes']) and table == int(gap['table']), 'extent')
        records.unwind.require(result == row['result'] == 'equal', hex(start))
        print(hex(start), row['step'], length, row['literal'], fde, table, result)
        count += 1
        size += length
        fixed += row['literal']
        fdes += fde
        tables += table
        for field, offset in [('fde', 12), ('fde', -1), ('cie', -4), ('lsda', 3)]:
            change = bytearray.fromhex(row[field])
            change[offset] ^= 1
            try:
                verdict = records.verdict(node, dict(row, **{field: change.hex()}))
            except (IndexError, ValueError):
                verdict = 'invalid'
            records.unwind.require(verdict != 'equal', f'{start:#x} accepted a changed {field}')
            controls += 1
    print(f'{count}/{len(gaps)} equal, {size} code bytes, {fixed} fixed, {fdes} FDE bytes, {tables} LSDA bytes')
    print(controls, 'corruptions detected')
    records.unwind.require(count == 16 and len(gaps) == count, 'incomplete recovery')


if __name__ == '__main__':
    check()
