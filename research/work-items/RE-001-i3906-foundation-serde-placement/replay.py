"""RE-001 #3906, RE-002 #11389. Place the seven #115 vendored JSON functions."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records  # noqa: E402

AUDIT = runpy.run_path(str(HERE.with_name('RE-001-node115-agy-foundation-relocation-fields') / 'verify.py'))
check = AUDIT['check']
PLAN = {0x173E180: (409, 10), 0x22F7460: (749, 16), 0x22F7ED0: (749, 16), 0x22F8440: (749, 16),
        0x4219A10: (893, 27), 0x50983D0: (544, 13), 0x50B4120: (283, 10)}


def inputs():
    doc = json.loads((HERE / 'inputs.json').read_bytes())
    check(doc['target_sha256'] == AUDIT['TARGET_SHA256'], 'target digest')
    rows = doc['windows']
    check([row['start'] for row in rows] == list(PLAN), 'incomplete input set')
    return rows


def place(start, body, fields):
    check((len(body), len(fields)) == PLAN[start], 'body size or relocation count')
    last = 0
    out = bytearray(body)
    for field in fields:
        offset = field['offset']
        check(field['kind'] in (2, 4, 9) and field['width'] == 4 and field['addend'] == -4,
              'unexpected RELA')
        check(last <= offset and body[offset:offset+4] == bytes(4), 'overlap or placeholder')
        struct.pack_into('<i', out, offset, field['target_va'] - (start + offset + 4))
        last = offset + 4
    return bytes(out)


def compare(rows):
    result = bytearray()
    counts = Counter()
    pending = []
    for row in rows:
        a = row['start']
        check((row['component'], row['dependency'], row['target']) ==
              ('foundation', 'vendored-crates', 'node115'), 'scope')
        body = AUDIT['load_source_bytes'](dict(row, size=PLAN[a][0]))
        fields = AUDIT['load_relocations'](row)
        pending.append((row, body, fields, place(a, body, fields)))
    # Freeze all displacements before reading the target, including the
    # two different writer call sites in each of the three array functions.
    img = AUDIT['NodeImage']()
    ends = {r['start']: r['end'] for r in eh_frame_records(img.raw)[1]}
    for row, body, fields, placed in pending:
        a = row['start']
        check(ends[a] == row['end'] == a + len(placed), 'complete FDE')
        target = img.read_text(a, len(placed))
        check(sha256(placed).hexdigest() == row['target_body_sha256'] and target == placed, 'text')
        for field in fields:
            checked, extra = AUDIT['validate_operand_and_dest'](img, a, body, target, field)
            check(not extra and int(checked['destination'], 16) == field['target_va'], 'destination')
            counts[field['kind']] += 1
        print(hex(a), sum(x == y for x, y in zip(body, target)), '->', len(body),
              'fields', len(fields), sha256(placed).hexdigest(), flush=True)
        result.extend(placed)
    print('RELA counts', sorted(counts.items()), flush=True)
    return bytes(result)


if __name__ == '__main__':
    print('node #115', AUDIT['TARGET_SHA256'], flush=True)
    output = compare(inputs())
    check(output == (HERE / 'placed.bin').read_bytes(), 'placed output')
    print('PASS', len(output), 'placed bytes', sha256(output).hexdigest(), flush=True)
