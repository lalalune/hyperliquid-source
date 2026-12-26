"""Compare the follow-up records and controls with the node from the original open.tsv snapshot."""
import argparse
import csv
import hashlib
import json
import re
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


PADDING_BUILDS = {
    'adjacent-order': 'pad/order',
    'adjacent-encode': 'pad/encode',
    'adjacent-set_global': 'pad/set_global',
    'adjacent-envelope': 'pad/envelope',
    'adjacent-signer': 'pad/signer',
    'adjacent-reply': 'reply-neighbors/target/release/deps',
}


def compare_padding(node, gaps, rows):
    """Keep and recheck the old observations, including the shorter envelope export."""
    with Path(__file__).with_name('padding-before.jsonl').open() as source:
        old = {r['start']: r for r in map(json.loads, source)}
    envelope = 0x38d91b0
    require = records.unwind.require
    require(set(old) == set(gaps) - {envelope}, 'prior padding rows')
    closing = Path(__file__).resolve().parents[1] / 'RE-010-i3912-action-wire-closing-table'
    with (closing / 'unwind-other.jsonl').open() as source:
        prior, = [r for r in map(json.loads, source) if r['start'] == envelope]
    print('start previous_cfa_bytes current_cfa_bytes unchanged_lsda')
    for start in gaps:
        if start == envelope:
            before = bytes.fromhex(prior['cfa'])
            table = prior['lsda']
        else:
            original = old[start]
            require(records.verdict(node, original) == 'padding', hex(start))
            before = records.unwind_registry.compiled_frame(original)['cfa']
            table = original['lsda']
        after = records.unwind_registry.compiled_frame(rows[start])['cfa']
        require(before == after + bytes(4) and table == rows[start]['lsda'], hex(start))
        print(hex(start), len(before), len(after), True)


def symbol_stem(name):
    return re.sub(r'17h[0-9a-f]{16}E$', '', name) if name.startswith('_ZN') else name


def comparable(row):
    """Called only on records with their CIE and table already resolved and checked."""
    name = row['symbol']
    # The parser follows this back-pointer to obtain the CIE bytes in the same row.
    fde = row['fde']
    normalized = dict(row, symbol=symbol_stem(name), fde=fde[:8] + fde[16:])
    fields = []
    for at, kind, label, addend in row['fde_relocations']:
        if at == 8 and label == name:
            label = symbol_stem(name)
        if at == 17 and re.fullmatch(r'GCC_except_table[0-9]+', label):
            label = 'GCC_except_table'
        fields.append([at, kind, label, addend])
    normalized['fde_relocations'] = fields
    return normalized


def check_objects(node, folder, expected, builds):
    """Require one object per row with the original code and the complete recorded frame."""
    u = records.unwind
    with Path(__file__).with_name('object-bodies.tsv').open() as source:
        hashes = {int(a, 16): h for a, h in (line.split() for line in source)}
    print('step start bytes raw fixed fields object_body_sha256 frame')
    for step, subdir in builds.items():
        todo = {a: r for a, r in expected.items() if r['step'] == step}
        u.require(bool(todo), f'unused build {step}')
        for path in sorted((folder / subdir).rglob('*.o')):
            data = path.read_bytes()
            if data[:4] != b'\x7fELF':
                continue
            obj = u.Object(data)
            for names, section, offset, size in obj.functions():
                for start, row in list(todo.items()):
                    if size != node.ends[start] - start:
                        continue
                    symbol = next((n for n in names if symbol_stem(n) == symbol_stem(row['symbol'])), None)
                    if symbol is None:
                        continue
                    body, fields = obj.body(section, offset, size)
                    code = node.unwind.body(start, size)
                    if not u.same_code(body, fields, code) or not obj.relaxed(section, offset, body, code):
                        continue
                    frame = obj.frame(section, offset)
                    result = u.cause(frame, node.unwind.frame(start))
                    fixed = size - sum(width for _, width in fields)
                    made = records.record(obj, symbol, section, offset, start, fixed, result, step)
                    made = json.loads(json.dumps(made))
                    if result != 'equal' or comparable(made) != comparable(row):
                        continue
                    if hashlib.sha256(body).hexdigest() != hashes[start]:
                        continue
                    u.require(records.verdict(node, made) == 'equal', 'rebuilt frame')
                    if made != row:
                        print('object-local', hex(start), symbol, made['fde'][8:16], made['fde_relocations'])
                    raw = sum(x == y for x, y in zip(body, code))
                    print(step, hex(start), size, raw, fixed, len(fields), hashlib.sha256(body).hexdigest(), result)
                    del todo[start]
            if not todo:
                break
        u.require(not todo, f'{step}: missing {list(map(hex, todo))}')


def check():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="work directory of rebuild-followup.sh")
    parser.add_argument('--padding', action='store_true', help='check the eight padding rows instead')
    args = parser.parse_args()
    label = 'padding' if args.padding else 'none'
    node = records.close.Node()
    with Path(__file__).with_name('open.tsv').open() as source:
        gaps = {int(r['start'], 16): r for r in csv.DictReader(source, delimiter='\t') if r['result'] == label}
    rows = {r['start']: r for r in records.stored()}
    print('RE-010 #3912 node #115', records.unwind.SHA256)
    if args.padding:
        compare_padding(node, gaps, rows)
    if args.objects:
        check_objects(node, args.objects, {a: rows[a] for a in gaps}, PADDING_BUILDS if args.padding else BUILDS)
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
    records.unwind.require(count == (8 if args.padding else 16) and len(gaps) == count, 'incomplete recovery')


if __name__ == '__main__':
    check()
