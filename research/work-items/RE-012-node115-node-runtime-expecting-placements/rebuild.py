#!/usr/bin/env python3
"""Place node-runtime Visitor::expecting literals from their callers' own diagnostics.

Every 25-byte thunk has the same code apart from one literal length, so a type
name read through the thunk's own displacement would make its placement
circular. Here the name comes from elsewhere:

  thunk VA -> dyn Expected vtable slot (.rela.dyn) -> visitor FDEs loading that
  vtable -> the separate "<type> with N elements" &str those FDEs also load.

All predictions are complete before any thunk byte is read from the target.
Thunks without exactly one such name are reported and left masked.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REGISTRY = 'research/byte-windows.json'
SIZE, FIELD, LENGTH_IMM = 25, 14, 19
ELEMENTS = re.compile(rb'((?:tuple struct|struct|enum) [\x21-\x7e]+) with \d+ elements?')
# REX.W/REX.WR lea reg, [rip + disp32]; lookahead keeps overlapping candidates.
LEA = re.compile(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])')


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Elf:
    def __init__(self, data):
        self.data = data
        self.sections = {s['name']: s for s in sections(data)}
        self.loaded = [s for s in self.sections.values() if s['flags'] & 2 and s['type'] != 8]
        relocations = self.sections['.rela.dyn']
        raw = data[relocations['offset']:relocations['offset'] + relocations['size']]
        self.relative = {slot: addend for slot, info, addend in struct.iter_unpack('<QQq', raw)
                         if info & 0xffffffff == 8}

    def read(self, va, size):
        for s in self.loaded:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'Unmapped range {va:#x}+{size}')

    def inside(self, name, va):
        s = self.sections[name]
        return s['address'] <= va < s['address'] + s['size']

    def string(self, slot):
        """Contents of a relocated &'static str at a .data.rel.ro slot, or None."""
        pointer = self.relative.get(slot)
        if pointer is None or not self.inside('.data.rel.ro', slot) or not self.inside('.rodata', pointer):
            return None
        length, = struct.unpack('<Q', self.read(slot + 8, 8))
        return self.read(pointer, length) if 0 < length < 256 else None


def load_windows(registry):
    """Original compiler candidates, whether or not this packet is registered."""
    rows = []
    for window in registry['windows']:
        if window['component'] != 'node-runtime':
            continue
        if window['evidence'] == f'{REL}/records.json':
            window = window['prior_candidate']
        if window['end'] - window['start'] == SIZE and window.get('relocations'):
            rows.append(window)
    return sorted(rows, key=lambda w: w['start'])


def candidate(window):
    source = window['source']
    body = (ROOT / source['path']).read_bytes()[source['offset']:source['offset'] + SIZE]
    if sha(body) != source['body_sha256']:
        raise ValueError('Compiler body digest changed: ' + window['id'])
    value = json.loads((ROOT / window['relocations']['path']).read_bytes())
    for key in window['relocations']['pointer']:
        value = value[key]
    value = [value] if isinstance(value, dict) else value
    if [(r['offset'], r['kind'], r['addend']) for r in value] != [(FIELD, 2, -4)]:
        raise ValueError('Unexpected thunk relocation: ' + window['id'])
    return body, value


def vtables(elf, starts):
    """32-byte dyn Expected tables: null drop, size 0, align 1, method at +24."""
    found = collections.defaultdict(list)
    for slot, addend in elf.relative.items():
        if addend in starts and elf.inside('.data.rel.ro', slot - 24) and slot - 24 not in elf.relative \
                and elf.read(slot - 24, 24) == struct.pack('<QQQ', 0, 0, 1):
            found[addend].append(slot - 24)
    return {start: sorted(tables) for start, tables in found.items()}


def lea_targets(code, base):
    for match in LEA.finditer(code):
        at = match.start()
        if at + 7 <= len(code):
            yield base + at, base + at + 7 + struct.unpack_from('<i', code, at + 3)[0]


def element_names(elf, fde):
    names = set()
    for _, destination in lea_targets(elf.read(fde['start'], fde['end'] - fde['start']), fde['start']):
        match = ELEMENTS.fullmatch(elf.string(destination) or b'')
        if match:
            names.add(match.group(1).decode())
    return names


def whole_literals(elf, name):
    """Occurrences of a whole description: no element-count or tuple-struct supersets."""
    s = elf.sections['.rodata']
    data, needle = elf.data[s['offset']:s['offset'] + s['size']], name.encode()
    whole, rejected = [], []
    at = data.find(needle)
    while at >= 0:
        partial = data[at + len(needle):at + len(needle) + 6] == b' with ' or data[max(0, at - 6):at] == b'tuple '
        (rejected if partial else whole).append(s['address'] + at)
        at = data.find(needle, at + 1)
    return whole, rejected


def predict(elf, windows, bodies):
    """Destination for each thunk VA, from vtables and callers only."""
    tables = vtables(elf, {w['start'] for w in windows})
    owner = {table: start for start, found in tables.items() for table in found}
    _, fdes, _ = fde_extents(elf.data)
    starts = [f['start'] for f in fdes]
    text = elf.sections['.text']
    users = collections.defaultdict(list)
    code = elf.data[text['offset']:text['offset'] + text['size']]
    for site, destination in lea_targets(code, text['address']):
        if destination in owner:
            at = bisect.bisect_right(starts, site) - 1
            if at >= 0 and site < fdes[at]['end']:
                users[owner[destination]].append((site, destination, fdes[at]))
    predictions = {}
    for window in windows:
        start = window['start']
        length, = struct.unpack_from('<I', bodies[start], LENGTH_IMM)
        witnesses, names = [], set()
        for site, table, fde in users[start]:
            found = {n for n in element_names(elf, fde) if len(n) == length}
            names |= found
            if found:
                witnesses.append({'site': hex(site), 'vtable': hex(table), 'fde': hex(fde['start']),
                                  'names': sorted(found)})
        row = {'start': start, 'literal_length': length, 'vtables': [hex(t) for t in tables.get(start, [])],
               'vtable_users': len(users[start]), 'witnesses': witnesses}
        if len(names) != 1:
            row['unplaced'] = 'no element-count name' if not names else 'ambiguous element-count names'
        else:
            row['type'] = names.pop()
            whole, rejected = whole_literals(elf, row['type'])
            row['rejected_literals'] = rejected
            if len(whole) == 1:
                row['destination'] = whole[0]
            else:
                row['unplaced'] = f'{len(whole)} whole literals'
        predictions[start] = row
    return predictions


def place(body, start, destination):
    out = bytearray(body)
    struct.pack_into('<i', out, FIELD, destination - 4 - (start + FIELD))
    return bytes(out)


def build():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA:
        raise ValueError('Target SHA-256 mismatch')
    elf = Elf(data)
    windows = load_windows(json.loads((ROOT / REGISTRY).read_bytes()))
    compiled = {w['start']: candidate(w) for w in windows}
    predictions = predict(elf, windows, {start: body for start, (body, _) in compiled.items()})

    placed, records, unplaced = bytearray(), [], []
    literals = {r['destination'] for r in predictions.values() if 'destination' in r}
    controls = collections.Counter()
    for window in windows:
        start, row = window['start'], predictions[window['start']]
        if 'destination' not in row:
            unplaced.append({'id': window['id'], **row, 'start': hex(start)})
            continue
        body, relocations = compiled[start]
        native = elf.read(start, SIZE)  # First read of any thunk byte.
        if sha(native) != window['target_body_sha256']:
            raise ValueError('Target window digest changed: ' + window['id'])
        linked = place(body, start, row['destination'])
        if not compare(linked, native, [])['raw_equal']:
            raise ValueError(f"Prediction contradicted at {start:#x}: {row['type']}")
        # Wrong-type and partial-literal destinations must not reproduce the thunk.
        for wrong in literals - {row['destination']}:
            if place(body, start, wrong) == native:
                raise ValueError('Another type literal also matched')
            controls['other_type_literals_rejected'] += 1
        for wrong in row['rejected_literals']:
            if place(body, start, wrong) == native:
                raise ValueError('A partial literal also matched')
            controls['partial_literals_rejected'] += 1
        record = {'id': window['id'], 'registered_label': window['label'], **row, 'start': hex(start),
                  'size': SIZE, 'offset': len(placed), 'destination': hex(row['destination']),
                  'compiler_body_sha256': window['source']['body_sha256'], 'linked_body_sha256': sha(linked),
                  'raw_equal_bytes_before': compare(body, native, relocations)['raw_equal_bytes'],
                  'raw_equal_bytes_after': SIZE}
        record['rejected_literals'] = len(row['rejected_literals'])
        records.append(record)
        placed += linked
    summary = {'candidate_thunks': len(windows), 'placed_raw_equal': len(records), 'left_masked': len(unplaced),
               'contradicted_predictions': 0, 'bytes': len(placed),
               'raw_equal_bytes_before': sum(r['raw_equal_bytes_before'] for r in records),
               'raw_equal_bytes_after': sum(r['raw_equal_bytes_after'] for r in records), **controls}
    return bytes(placed), {'schema_version': 1, 'component': 'node-runtime', 'issue': 3927,
                           'target': {'path': TARGET, 'sha256': TARGET_SHA},
                           'summary': summary, 'records': records, 'unplaced': unplaced}


def register(placed, document):
    """Replace the placed candidates in the registry, retaining each original."""
    path = ROOT / REGISTRY
    registry = json.loads(path.read_bytes())
    by_id = {r['id']: r for r in document['records']}
    for at, window in enumerate(registry['windows']):
        record = by_id.get(window['id'])
        if record is None:
            continue
        prior = window['prior_candidate'] if window['evidence'] == f'{REL}/records.json' else window
        registry['windows'][at] = {
            **{k: prior[k] for k in ('id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256')},
            'source': {'path': f'{REL}/placed.bin', 'encoding': 'binary', 'offset': record['offset'],
                       'body_sha256': record['linked_body_sha256']},
            'source_kind': prior['source_kind'],
            'boundary_basis': prior['boundary_basis'] + '; literal placed from caller diagnostics',
            'evidence': f'{REL}/records.json', 'relocations': None, 'prior_candidate': prior}
    for name in ('placed.bin', 'records.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--write', action='store_true')
    action.add_argument('--register', action='store_true')
    args = parser.parse_args()
    placed, document = build()
    encoded = (json.dumps(document, indent=1) + '\n').encode()
    if args.write:
        (PACKET / 'placed.bin').write_bytes(placed)
        (PACKET / 'records.json').write_bytes(encoded)
    elif (PACKET / 'placed.bin').read_bytes() != placed or (PACKET / 'records.json').read_bytes() != encoded:
        raise SystemExit('Committed evidence differs from the rebuild')
    if args.register:
        register(placed, document)
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
