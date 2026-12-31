"""RE-005 #3912. Place the data operands of all eleven #115 Action dispatchers."""
import argparse
from bisect import bisect_left
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_signing_digest_115 as model
from byte_progress import compare

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
VARIANTS = ROOT / 'src/action-wire/src/variants.rs'
ALT = HERE.with_name('RE-010-alt-action-serializers')
WAVE = HERE.with_name('RE-010-i3912-action-wire-relocations-wave1')
# Distinct registered compiler sources. Do not assign a callback build to a
# second function merely because its relocation-free body is the same.
SOURCES = {
    ALT: ('comparison.json', 'bodies.bin', (0x2bc95f0, 0x2bd0ef0, 0x36aef70, 0x4d81e00, 0x4d89700)),
    HERE.with_name('RE-010-i3912-action-serializer-2bcbbf0'):
        ('records.json', 'rebuilt.hex', (0x2bcbbf0,)),
    HERE.with_name('RE-010-i3912-action-serializer-match'):
        ('records.json', 'rebuilt.hex', (0x2bce570, 0x36b3f80, 0x4d84400, 0x4d86d80)),
    HERE.with_name('RE-005-node115-action-serialize-dispatch'):
        ('records.json', 'rebuilt.bin', (0x36b1600,)),
}
WIDTHS = (4, 8, 16, 32)
COUNT = 92


def need(value, why):
    if not value:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def schema():
    source = VARIANTS.read_text()
    rows = re.findall(r'index: (\d+), canonical_tag: (0x[0-9a-f]+), '
                      r'variant_name: "(\w+)", wire_name: "(\w+)"', source)
    units = {int(i): name for i, name in re.findall(r'(\d+) => Some\("(\w+Action)"\)', source)}
    need(len(rows) == COUNT and len(units) == 3, 'schema length')
    need('enum_name: "Action"' in source and 'tag_key: "type"' in source, 'tag schema')
    names = []
    for index, (i, tag, name, wire) in enumerate(rows):
        need(int(i) == index and int(tag, 16) == 0x86+index, 'schema index')
        group = ['Action', name, 'type', wire]
        if index in units:
            group.append(units[index])
        names.append(group)
    return names


def compiler_inputs(names):
    """Project unlinked Rust sections and linker metadata only."""
    results, orders = {}, set()
    for folder, (report, archive, starts) in SOURCES.items():
        doc = json.loads((folder/report).read_bytes())
        need(doc['target_sha256'] == SHA, 'compiler archive identity')
        sections = (folder/archive).read_bytes()
        if archive.endswith('.hex'):
            sections = bytes.fromhex(sections.decode())
        for row in doc['records']:
            start = row['start']
            if start not in starts:
                continue
            pos = row['source_offset']
            body = sections[pos:pos+row['end']-start]
            need(start not in results and sha(body) == row['source_body_sha256'], 'compiler digest')
            fields = [{k: f[k] for k in ('offset', 'kind', 'width', 'addend')}
                      for f in row['relocations']]
            for f in fields:
                off = f['offset']
                need((f['width'], f['addend']) == (4, -4) and f['kind'] in (2, 4)
                     and body[off:off+4] == bytes(4), 'unlinked field')
            if folder == ALT:
                # These are the jump-table addends exported by the Rust object
                # reader. Discard every absolute address and target binding.
                role, offsets = row['refers'][0]
                need(role == 'table' and len(set(offsets)) == len(offsets) == COUNT, 'object table')
                order = tuple(sorted(range(COUNT), key=offsets.__getitem__))
                keys = [bytes.fromhex(ref[1]).decode() for ref in row['refers'] if ref[0] == 'bytes']
                need(keys == [k for i in order for k in names[i]], 'Rust names')
                orders.add(order)
            results[start] = body, fields
    need(len(results) == 11 and len(orders) == 1, 'dispatcher set or compiler order')
    return dict(sorted(results.items())), orders.pop()


def layout(body, fields, names, order):
    """Recover entry offsets from the first LEA and optional receiver adjustment."""
    data = [f['offset'] for f in fields if f['kind'] == 2]
    need(len(data) == 372 and data == sorted(set(data)), 'PC32 set')
    cursor = 1
    arms, keys = [None]*COUNT, {}
    for i in order:
        off = data[cursor]
        need(body[off-3:off] == bytes.fromhex('488d05'), 'name LEA')
        prefix = body[off-7:off-3]
        if prefix in (bytes.fromhex('4883c608'), bytes.fromhex('4883c708')):
            arms[i] = off-7
        else:
            need(prefix[-1:] == b'\xc3' or (i == 0 and prefix[-2:] == b'\xff\xe1'), 'arm boundary')
            arms[i] = off-3
        for k in names[i]:
            keys[data[cursor]] = k
            cursor += 1
    need(cursor == len(data) and len(keys) == 371 and len(set(arms)) == COUNT, 'layout')
    return data[0], arms, keys


def tightest(options):
    """Shortest range of starting addresses containing every member once."""
    need(all(options.values()), 'missing constant')
    spans = []
    for low in sorted({a for choices in options.values() for a in choices}):
        chosen = {}
        for key, choices in options.items():
            i = bisect_left(choices, low)
            if i == len(choices):
                break
            chosen[key] = choices[i]
        if len(chosen) == len(options):
            spans.append((max(chosen.values())-low, low, chosen))
    spans.sort()
    width, low, chosen = spans[0]
    need(len(spans) == 1 or width < spans[1][0], 'ambiguous span')
    for choices in options.values():
        need(sum(low <= x <= low+width for x in choices) == 1, 'ambiguous constant')
    return chosen, dict(first=low, span=width, next_span=spans[1][0] if len(spans) > 1 else None,
                        candidates=options)


def pools(base, data, names):
    def matches(key):
        return [base+m.start() for m in re.finditer(re.escape(key.encode()), data)]

    constants, evidence = {}, {}
    keys = sorted({s for group in names for s in group})
    for width in WIDTHS:
        group = {k: [a for a in matches(k) if a % width == 0] for k in keys if len(k) == width}
        addresses, facts = tightest(group)
        constants.update(addresses)
        evidence[str(width)] = facts

    # Two strings per variant. Power-of-two fixed widths have separate
    # aligned storage. Each remaining run occurs once per table family.
    groups = [constants.copy() for _ in range(3)]
    runs = {}
    for column, label in [(1, 'variant'), (3, 'wire')]:
        parts = ['Action'] if column == 1 else []
        parts += [group[column] for group in names if len(group[column]) not in WIDTHS]
        text = ''.join(parts)
        starts = matches(text)
        need(len(starts) == len(groups), 'string run count')
        runs[label] = dict(starts=starts, count=len(parts), length=len(text))
        for start, group in zip(starts, groups, strict=True):
            pos = start
            for key in parts:
                group[key] = pos
                pos += len(key)

    unit_names = [group[4] for group in names if len(group) == 5]
    anchors = runs['variant']['starts']
    units = []
    for start, group in zip(anchors, groups, strict=True):
        options = {k: [addr for addr in matches(k)
                       if nearest(anchors, addr) == start] for k in unit_names}
        selected, facts = tightest(options)
        units.append(facts)
        group.update(selected)
        need(sorted(group) == keys and len(keys) == 189, 'pool coverage')
        for key, addr in group.items():
            need(data[addr-base:addr-base+len(key)] == key.encode(), 'literal')
    return groups, dict(aligned=evidence, runs=runs, units=units)


def nearest(starts, point):
    ordered = sorted((abs(s-point), s) for s in starts)
    need(ordered[0][0] < ordered[1][0], 'ambiguous family')
    return ordered[0][1]


def find_tables(base, data, layouts):
    first = {s+arms[0]: s for s, (_, arms, _) in layouts.items()}
    found = {}
    need(len(first) == len(layouts) and base % 4 == 0, 'table alignment')
    for i, (delta,) in enumerate(struct.iter_unpack('<i', data[:len(data)//4*4])):
        table = base+i*4
        start = first.get(table+delta)
        if start is None or i*4+4*COUNT > len(data):
            continue
        offsets = [table+v-start for v in struct.unpack_from('<92i', data, i*4)]
        if offsets == layouts[start][1]:
            need(start not in found, 'duplicate table')
            found[start] = table
    need(found.keys() == layouts.keys(), 'no complete table')
    return found


def predict(base, data, names, inputs, order):
    """The only node section passed to prediction is .rodata."""
    layouts = {s: layout(body, fields, names, order) for s, (body, fields) in inputs.items()}
    tables = find_tables(base, data, layouts)
    groups, facts = pools(base, data, names)
    anchors = [g['Action'] for g in groups]
    result = {}
    for start, (table_field, arms, keys) in layouts.items():
        table = tables[start]
        group = anchors.index(nearest(anchors, table))
        need(nearest(facts['runs']['wire']['starts'], table) == facts['runs']['wire']['starts'][group],
             'different name and wire pools')
        addresses = {table_field: ('jump_table', table)}
        addresses.update({off: (key, groups[group][key]) for off, key in keys.items()})
        result[start] = dict(pool=group, table=table, arms=arms, addresses=addresses)
    return result, facts


def previous(inputs):
    """Account for previously placed PC32 operands and one existing PLT32."""
    wave = json.loads((WAVE/'comparison.json').read_bytes())
    need(wave['target_sha256'] == SHA, 'Wave 1 identity')
    archive = (WAVE/'placed.bin').read_bytes()
    prior = dict(inputs)
    for row in wave['records']:
        start = row['start']
        if start not in inputs:
            continue
        offset = row['source_offset']
        body, fields = inputs[start]
        placed = archive[offset:offset+len(body)]
        need(sha(placed) == row['source_body_sha256'], 'prior source digest')
        remaining = row['relocations']
        need(all(f in fields for f in remaining), 'prior masks')
        reset = bytearray(placed)
        for f in fields:
            if f not in remaining:
                reset[f['offset']:f['offset']+4] = bytes(4)
        need(reset == body, 'prior placement outside compiler fields')
        prior[start] = placed, remaining
    return prior


def verify_one(image, start, body, fields, prior, placement):
    end = start+len(body)
    need(image.exact_fde(start) == (start, end), 'dispatcher FDE')
    pos = image.offset(start)
    target = image.blob[pos:pos+len(body)]
    old, old_masks = prior
    before = compare(old, target, old_masks)
    need(before['relocation_qualified'], 'prior candidate')
    live = {f['offset'] for f in old_masks if f['kind'] == 2}
    keep = [f for f in old_masks if f['kind'] == 4]
    addresses = placement['addresses']
    need(addresses.keys() == {f['offset'] for f in fields if f['kind'] == 2}, 'PC32 fields')
    result = bytearray(old)
    lines = []
    for off, (role, addr) in addresses.items():
        value = struct.pack('<i', addr-(start+off+4))
        need(off in live or old[off:off+4] == value, 'prior PC32 disagreement')
        result[off:off+4] = value
        need(result[off:off+4] == target[off:off+4], 'data reference mismatch')
        shifted = struct.pack('<i', addr+8-(start+off+4))
        need(shifted != target[off:off+4], 'accepted shift')
        lines.append(f'{start:#x}\t{off}\t{role}\t{addr:#x}\t{int(off in live)}')
    after = compare(result, target, keep)
    need(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
         'after placement')
    record = dict(start=start, end=end, pool=placement['pool'], table=placement['table'],
                  arm_offsets=placement['arms'], placed=len(live), shifted_rejected=len(lines),
                  compiler_sha256=sha(body), prior_sha256=sha(old), source_body_sha256=sha(result),
                  target_body_sha256=sha(target), relocations=keep, before=before, after=after)
    return record, bytes(result), lines


def analyze(image):
    names = schema()
    inputs, order = compiler_inputs(names)
    section = image.named['.rodata']
    offset = section['offset']
    rodata = image.blob[offset:offset+section['size']]
    # Finish the entire batch before reading any target bodies or prior links.
    placements, pools_found = predict(section['address'], rodata, names, inputs, order)
    prior = previous(inputs)
    archive = bytearray()
    records = []
    lines = ['dispatcher\toffset\trole\taddress\tnew']
    for start, placement in placements.items():
        record, code, rows = verify_one(image, start, *inputs[start], prior[start], placement)
        record['source_offset'] = len(archive)
        archive.extend(code)
        records.append(record)
        lines.extend(rows)
    report = dict(target_sha256=SHA, schema_sha256=sha(VARIANTS.read_bytes()), order=order,
                  rodata_sha256=sha(rodata), pools=pools_found, records=records)
    return report, bytes(archive), '\n'.join(lines)+'\n'


def render(report, archive, fields):
    return {'comparison.json': json.dumps(report, separators=(',', ':'), sort_keys=True)+'\n',
            'placed.hex': '\n'.join(archive[i:i+64].hex() for i in range(0, len(archive), 64))+'\n',
            'operands.tsv': fields}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, blob, text = analyze(model.load_image(NODE, SHA))
    for name, contents in render(report, blob, text).items():
        if args.write:
            (HERE/name).write_text(contents)
        need((HERE/name).read_text() == contents, 'drift in '+name)
    print('node115', SHA)
    rows = report['records']
    for r in rows:
        print(hex(r['start']), 'table', hex(r['table']), r['placed'], 'new PC32,',
              r['before']['raw_equal_bytes'], '->', r['after']['raw_equal_bytes'],
              'raw equal, remaining PLT32', len(r['relocations']))
    print(len(rows), 'FDEs,', len(blob), 'bytes,', sum(r['placed'] for r in rows),
          'new fields,', sum(r['shifted_rejected'] for r in rows), 'shifts rejected')
    print(sum(r['before']['raw_equal_bytes'] for r in rows), '->',
          sum(r['after']['raw_equal_bytes'] for r in rows), 'raw equal,',
          sum(len(r['relocations']) for r in rows), 'PLT32 still masked')
