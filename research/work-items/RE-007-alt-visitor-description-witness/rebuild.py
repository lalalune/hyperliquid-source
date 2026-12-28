#!/usr/bin/env python3
"""Place Serde `Visitor::expecting` operands from a witness outside the function.

The registered names of these windows were read from the very operand that has
to be placed, so they are not evidence for it. Here the name comes from the
deserializer that raises errors with the visitor instead:

  expecting body VA -> `dyn Expected` vtable holding it -> FDEs that load that
  vtable -> "<name> with N elements" literals loaded by the same FDEs

Only names whose length equals the immediate in our compiled body survive, and
exactly one must remain. The name must then occur exactly once in .rodata
outside the "<name> with N elements" family. All predictions are completed
before any target body is compared. No captured code is executed.
"""
import argparse
import bisect
import collections
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMPONENTS = ('action-dispatch', 'action-wire', 'orderbook', 'risk')
# mov rdi,[rsi]; mov rax,[rsi+8]; mov rax,[rax+24]; lea rsi,[rip+X]; mov edx,LEN; jmp rax
SHAPE = re.compile(rb'\x48\x8b\x3e\x48\x8b\x46\x08\x48\x8b\x40\x18\x48\x8d\x35....\xba(....)\xff\xe0', re.S)
FIELD = 14
ELEMENTS = re.compile(rb'(.+) with \d+ elements?', re.S)
EXPECTED_HEADER = struct.pack('<QQQ', 0, 0, 1)


class Image:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        require(digest(self.data) == SHA, 'Target is not node #115')
        self.sections = {s['name']: s for s in sections(self.data)}
        self.text, self.text_va = self.section('.text')
        self.rodata, self.rodata_va = self.section('.rodata')
        self.relro, self.relro_va = self.section('.data.rel.ro')
        rela = self.sections['.rela.dyn']
        self.relative = {}
        for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', self.data, at)
            if info & 0xffffffff == 8:
                self.relative[slot] = addend
        self.fdes = sorted((f['start'], f['end']) for f in eh_frame_records(self.data)[1])
        self.extents = set(self.fdes)
        self.starts = [f[0] for f in self.fdes]

    def section(self, name):
        s = self.sections[name]
        return self.data[s['offset']:s['offset'] + s['size']], s['address']

    def fde(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.fdes[i][1] else None

    def body(self, start, end):
        return self.text[start - self.text_va:end - self.text_va]

    def relro_qword(self, va):
        return struct.unpack_from('<Q', self.relro, va - self.relro_va)[0]


def collect(registry):
    """Freeze the inputs, so that later registry changes do not alter this replay.

    Windows already linked by an earlier packet contribute their original compiler
    body to the accuracy count only (in_scope false).
    """
    cache, rows = {}, []
    for window in registry['windows']:
        if window['end'] - window['start'] != 25 or window.get('comparison_mode'):
            continue
        original = window
        while original.get('relocations') is None and isinstance(original.get('prior_candidate'), dict) \
                and 'source' in original['prior_candidate']:
            original = original['prior_candidate']
        source = original['source']
        if source['path'] not in cache:
            raw = (ROOT / source['path']).read_bytes()
            cache[source['path']] = bytes.fromhex(raw.decode()) if source['encoding'] == 'hex' else raw
        begin = source.get('offset', 0)
        body = cache[source['path']][begin:begin + 25]
        match = SHAPE.fullmatch(body)
        if match and body[FIELD:FIELD + 4] == bytes(4):
            in_scope = window['component'] in COMPONENTS and window.get('relocations') is not None
            keys = window if in_scope else ('id', 'component', 'start', 'end')
            rows.append({'in_scope': in_scope, 'window': {**{k: window[k] for k in keys}, 'source': source}})
    return {'schema_version': 1, 'windows': rows}


def candidate_bodies(inputs):
    cache = {}
    for row in inputs['windows']:
        window, source = row['window'], row['window']['source']
        if source['path'] not in cache:
            raw = (ROOT / source['path']).read_bytes()
            cache[source['path']] = bytes.fromhex(raw.decode()) if source['encoding'] == 'hex' else raw
        begin = source.get('offset', 0)
        body = cache[source['path']][begin:begin + 25]
        require(digest(body) == source['body_sha256'], 'Archived compiler body changed')
        yield window, body, struct.unpack('<I', SHAPE.fullmatch(body)[1])[0], row['in_scope']


def predict(image, starts):
    """Map expecting-body VA and length to a literal VA, never reading the body."""
    relro_end = image.relro_va + len(image.relro)
    names, vtables = {}, {}
    for slot, addend in image.relative.items():
        if not image.relro_va <= slot < relro_end - 8:
            continue
        if image.rodata_va <= addend < image.rodata_va + len(image.rodata) and slot + 8 not in image.relative:
            size = image.relro_qword(slot + 8)
            if 8 < size < 200:
                at = addend - image.rodata_va
                match = ELEMENTS.fullmatch(image.rodata[at:at + size])
                if match:
                    names[slot] = match[1]
        base = slot - 24
        if addend in starts and base >= image.relro_va and base not in image.relative \
                and image.relro[base - image.relro_va:][:24] == EXPECTED_HEADER:
            vtables[base] = addend
    users, loaded = collections.defaultdict(set), collections.defaultdict(set)
    for match in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)', image.text, re.S):
        pass_va = image.text_va + match.end() + struct.unpack('<i', match[1])[0]
        if pass_va in vtables or pass_va in names:
            owner = image.fde(image.text_va + match.start())
            if owner is None:
                continue
            if pass_va in vtables:
                users[vtables[pass_va]].add((owner, pass_va))
            else:
                loaded[owner].add((names[pass_va], pass_va))
    out = {}
    for start, length in starts.items():
        chains = [(owner, vtable, name, slot) for owner, vtable in sorted(users[start])
                  for name, slot in sorted(loaded[owner]) if len(name) == length]
        found = sorted({c[2] for c in chains})
        if len(found) != 1:
            out[start] = {'status': 'ambiguous-name' if found else 'no-witness'}
            continue
        hits = [m.start() for m in re.finditer(re.escape(found[0]), image.rodata)
                if image.rodata[m.end():m.end() + 6] != b' with ']
        owner, vtable, name, slot = chains[0]
        row = {'name': name.decode(), 'witness_fdes': sorted({c[0] for c in chains}),
               'vtable': vtable, 'elements_slot': slot}
        if len(hits) != 1:
            out[start] = {'status': 'repeated-literal' if hits else 'no-literal', **row}
        else:
            out[start] = {'status': 'predicted', **row, 'destination': image.rodata_va + hits[0]}
    return out


def place(body, start, destination):
    out = bytearray(body)
    struct.pack_into('<i', out, FIELD, destination - (start + FIELD + 4))
    return bytes(out)


def build(inputs):
    image = Image()
    rows = list(candidate_bodies(inputs))
    plan = predict(image, {w['start']: length for w, _, length, _ in rows})  # frozen here
    fixed_destinations = sorted({p['destination'] for p in plan.values() if p['status'] == 'predicted'})
    calibration, scope = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    records, previous, misses, placed = [], [], [], bytearray()
    shifted = swapped = 0
    for window, body, _, in_scope in rows:
        start, end = window['start'], window['end']
        require((start, end) in image.extents, 'Window is not an exact FDE')
        target, prediction = image.body(start, end), plan[start]
        status = prediction['status']
        if status == 'predicted':
            linked = place(body, start, prediction['destination'])
            status = 'confirmed' if linked == target else 'refuted'
            if status == 'refuted':
                misses.append({'id': window['id'], 'start': start, **{k: v for k, v in prediction.items() if k != 'status'}})
        calibration[window['component']][status] += 1
        if not in_scope:
            continue
        scope[window['component']][status] += 1
        if status != 'confirmed':
            continue
        require(place(body, start, prediction['destination'] + 8) != target, 'Shift control matched')
        shifted += 1
        require(all(place(body, start, d) != target for d in fixed_destinations if d != prediction['destination']),
                'Another predicted literal also matched')
        swapped += len(fixed_destinations) - 1
        before = compare(body, target, [{'offset': FIELD, 'width': 4, 'kind': 2, 'addend': -4}])
        after = compare(linked, target, [])
        require(before['relocation_qualified'] and after['raw_equal'], 'Comparison failed')
        records.append({'id': window['id'], 'component': window['component'], 'start': start, 'end': end,
                        'offset': len(placed), 'unlinked_sha256': digest(body), 'linked_sha256': digest(linked),
                        'raw_equal_bytes_before': before['raw_equal_bytes'],
                        **{k: v for k, v in prediction.items() if k != 'status'}})
        previous.append(window)
        placed += linked
    total = lambda table: dict(sorted(sum(table.values(), collections.Counter()).items()))
    document = {
        'schema_version': 1, 'work_item': HERE.name, 'target': {'path': TARGET, 'sha256': SHA},
        'field': {'offset': FIELD, 'width': 4, 'kind': 2, 'addend': -4},
        'summary': {
            'linked_windows': len(records), 'bytes': len(placed),
            'raw_equal_bytes_before': sum(r['raw_equal_bytes_before'] for r in records),
            'scope': {k: dict(sorted(v.items())) for k, v in sorted(scope.items())}, 'scope_total': total(scope),
            'all_components': {k: dict(sorted(v.items())) for k, v in sorted(calibration.items())},
            'all_components_total': total(calibration),
            'shift_controls': shifted, 'alternative_literal_controls': swapped},
        'refuted_predictions': misses, 'records': records}
    return document, bytes(placed), previous


def linked_window(base, record):
    return {**{k: v for k, v in base.items() if k not in ('source', 'evidence', 'relocations', 'boundary_basis')},
            'boundary_basis': base['boundary_basis'] + '; operand linked from an outside witness',
            'source': {'path': f'{REL}/placed.bin', 'encoding': 'binary', 'offset': record['offset'],
                       'body_sha256': record['linked_sha256']},
            'evidence': f'{REL}/comparison.json', 'relocations': None, 'prior_candidate': base}


def update_registry(rel, pairs):
    """Replace original or own entries; leave entries another packet has changed since."""
    index = ROOT / 'research/byte-windows.json'
    updates, skipped = dict(pairs), []
    for path in (index, *(ROOT / s for s in json.loads(index.read_text(encoding="utf-8")).get('shards', ()))):
        document, changed = json.loads(path.read_text(encoding="utf-8")), path == index
        for i, window in enumerate(document['windows']):
            new = updates.get(window['id'])
            if new is None or window == new:
                continue
            if window == new['prior_candidate'] or window['source']['path'].startswith(rel + '/'):
                document['windows'][i], changed = new, True
            else:
                skipped.append(window['id'])
        if path == index:
            for name in ('comparison.json', 'placed.bin'):
                document['evidence_sha256'][f'{rel}/{name}'] = digest((ROOT / rel / name).read_bytes())
        if changed:
            path.write_text(json.dumps(document, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    print('registry entries changed elsewhere and left alone:', skipped, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--collect', action='store_true', help='freeze inputs.json from the current registry')
    parser.add_argument('--write', action='store_true', help='write packet files and update the byte-window registry')
    args = parser.parse_args()
    if args.collect:
        registry = load_registry(ROOT)
        (HERE / 'inputs.json').write_text(json.dumps(collect(registry), separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    document, placed, previous = build(json.loads((HERE / 'inputs.json').read_text(encoding="utf-8")))
    text = json.dumps(document, indent=1) + '\n'
    if args.write:
        (HERE / 'comparison.json').write_text(text, encoding="utf-8")
        (HERE / 'placed.bin').write_bytes(placed)
        update_registry(REL, [(r['id'], linked_window(b, r))
                              for b, r in zip(previous, document['records'], strict=True)])
    else:
        require((HERE / 'placed.bin').read_bytes() == placed, 'placed.bin differs from the replay')
        require((HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'comparison.json differs from the replay')
    print(json.dumps(document['summary'], indent=1))


if __name__ == '__main__':
    main()
