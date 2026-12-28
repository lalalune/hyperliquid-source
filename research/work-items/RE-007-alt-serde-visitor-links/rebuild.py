#!/usr/bin/env python3
"""Link registered Serde visitor and serializer bodies against node #115.

Input is compiler output described by extract.py (symbols.json). Every operand
is predicted from the symbol's contents and from functions outside this packet;
no operand of a window in this packet is read before all predictions are fixed.
No captured code is executed.
"""
import argparse
import bisect
import collections
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, load_registry, require  # noqa: E402

SPEC = importlib.util.spec_from_file_location(
    'alt_visitor_witness', HERE.parent / 'RE-007-alt-visitor-description-witness/rebuild.py')
WITNESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WITNESS)
BINDINGS = HERE.parent / 'RE-002-node115-thinlto-external-slots-link/bindings.json'
NEAR = 4096  # bytes added to a distance before comparing it with the runner-up
MARGIN = 4


def stem(name):
    return re.sub(r'17h[0-9a-f]{16}E.*', '', name)


def positions(data, needle, base):
    out, at = [], data.find(needle)
    while at >= 0:
        out.append(base + at)
        at = data.find(needle, at + 1)
    return out


class Linker:
    def __init__(self, image, symbols, windows):
        self.image, self.symbols = image, symbols
        self.windows = {w['id']: w for w in windows}
        self.scope = {w['start'] for w in windows}
        self.memo = {}
        self.slots = collections.defaultdict(list)
        for slot, value in image.relative.items():
            self.slots[value].append(slot)
        self.by_size = collections.defaultdict(list)
        for start, end in image.fdes:
            self.by_size[end - start].append(start)
        self.strings = collections.defaultdict(list)
        for slot, value in image.relative.items():
            if image.relro_va <= slot <= image.relro_va + len(image.relro) - 16 and slot + 8 not in image.relative \
                    and image.rodata_va <= value < image.rodata_va + len(image.rodata):
                size = image.relro_qword(slot + 8)
                if size < 400:
                    at = value - image.rodata_va
                    self.strings[image.rodata[at:at + size]].append(slot)
        self.string_sets = {}
        self.imports = self.load_imports()
        self.words = None

    def load_imports(self):
        """Symbol bindings established by an earlier packet, rechecked against dynamic relocations."""
        pinned = json.loads(BINDINGS.read_text(encoding="utf-8"))
        out = {(kind, stem(name)): va for kind, name, va in pinned['bindings']}
        for name, va in pinned['allocator'].items():
            if len(self.slots[va]) == 1:
                out[9, name] = self.slots[va][0]
        got = self.image.sections['.got']
        for (kind, _), va in out.items():
            require(kind != 9 or got['address'] <= va < got['address'] + got['size'], 'Binding is not a GOT slot')
        return out

    def cached(self, key, make):
        if key not in self.memo:
            self.memo[key] = make()
        return self.memo[key]

    def literal_hits(self, needle):
        return self.cached(('bytes', needle), lambda: positions(self.image.rodata, needle, self.image.rodata_va))

    def jump_table(self, start, cells):
        """Addresses T with int32[T + offset] + T == start + arm for every cell."""
        image = self.image
        if self.words is None:
            self.words = collections.defaultdict(list)
            for i, (word,) in enumerate(struct.iter_unpack('<i', image.rodata[:len(image.rodata) & ~3])):
                if word < 0x6000000:
                    self.words[word + image.rodata_va + 4 * i].append(image.rodata_va + 4 * i)
        (first, arm), limit = cells[0], len(image.rodata) - 4
        out = []
        for at in self.words.get(start + arm + first, ()):
            table = at - first
            if all(0 <= table + o - image.rodata_va <= limit
                   and struct.unpack_from('<i', image.rodata, table + o - image.rodata_va)[0] + table == start + a
                   for o, a in cells):
                out.append(table)
        return out

    def tables(self, strings):
        def make():
            sets = []
            for text in strings:
                raw = text.encode()
                if raw not in self.string_sets:
                    self.string_sets[raw] = set(self.strings.get(raw, ()))
                sets.append(self.string_sets[raw])
            return sorted(s for s in sets[0] if all(s + 16 * i in other for i, other in enumerate(sets)))
        return self.cached(('table', tuple(strings)), make)

    def loaded_literals(self, start, size):
        body = self.image.body(start, start + size)
        out = []
        for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....)', body, re.S):
            at = start + m.end() + struct.unpack('<i', m[1])[0] - self.image.rodata_va
            if 0 <= at < len(self.image.rodata):
                out.append(self.image.rodata[at:at + 18])
        return out

    def copies(self, key):
        """Functions outside this packet with the callee's instructions and the callee's own literals."""
        def make():
            body = self.symbols['bodies'][key]
            masked, size = bytes.fromhex(body['masked']), len(body['masked']) // 2
            out = []
            for start in self.by_size[size]:
                candidate = bytearray(self.image.body(start, start + size))
                for at in body['fields']:
                    candidate[at:at + 4] = bytes(4)
                if candidate == masked and start not in self.scope:
                    loaded = self.loaded_literals(start, size)
                    if all(any(x.startswith(bytes.fromhex(y)) for x in loaded) for y in body['literals']):
                        out.append(start)
            return out
        return self.cached(('copies', key), make)

    def prepare(self):
        """Collect candidates, then the layout evidence shared by all predictions."""
        self.pools, self.anchors = {}, []
        unique = collections.defaultdict(list)
        wanted = set()
        for row in self.symbols['windows']:
            start = self.windows[row['id']]['start']
            for option in row['options']:
                for field in option['fields']:
                    choices = self.candidates(field, start)
                    if 'pool' in field and len(choices) == 1:
                        unique[len(field['pool']) // 2].append(choices[0])
                    if 'jump' in field and len(choices) == 1:
                        self.anchors.append((start, choices[0]))
                    if choices and len(choices) > 1:
                        wanted.update(choices)
        # Merged constants lie in adjacent 16-, 8- and 4-byte pools before the jump tables.
        # A pool ends somewhere before the first unique hit of the next one, so a constant
        # is accepted only if it occurs once between its neighbours' known entries.
        edges = [(self.image.rodata_va, self.image.rodata_va), *((min(unique[e]), max(unique[e])) for e in (16, 8, 4)),
                 (min(t for _, t in self.anchors),) * 2]
        for i, entry in enumerate((16, 8, 4), 1):
            require(edges[i - 1][1] < edges[i][0] and edges[i][1] < edges[i + 1][0], 'Constant pools overlap')
            self.pools[entry] = edges[i - 1][1], edges[i + 1][0]
        self.anchors = sorted(set(self.anchors))
        self.inversions = sum(a[1] > b[1] for a, b in zip(self.anchors, self.anchors[1:]))
        self.users = collections.defaultdict(list)
        text, base = self.image.text, self.image.text_va
        for pattern in (rb'[\xe8\xe9]', rb'[\x48-\x4f][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'):
            for m in re.finditer(pattern, text):
                if m.end() + 4 <= len(text):
                    value = base + m.end() + 4 + int.from_bytes(text[m.end():m.end() + 4], 'little', signed=True)
                    if value in wanted:
                        owner = self.image.fde(base + m.start())
                        if owner is not None and owner not in self.scope:
                            self.users[value].append(base + m.start())

    def candidates(self, field, start):
        if 'pool' in field:
            size = len(field['pool']) // 2
            return [x for x in self.literal_hits(bytes.fromhex(field['pool'])) if x % size == 0]
        if 'jump' in field:
            return self.cached((start, repr(field['jump'])), lambda: self.jump_table(start, field['jump']))
        if 'table' in field:
            return self.tables(field['table'])
        if 'bytes' in field:
            return self.literal_hits(bytes.fromhex(field['bytes']))
        if 'code' in field:
            if (field['kind'], field['code']) in self.imports:
                return [self.imports[field['kind'], field['code']]]
            found = self.copies(field['body']) if 'body' in field else []
            return [s for f in found for s in self.slots[f]] if field['kind'] == 9 else found
        return []

    def held_out(self, start, choices):
        """The choice used by the nearest outside function on each side, if they agree."""
        before = max(((u, c) for c in choices for u in self.users[c] if u < start), default=None)
        after = min(((u, c) for c in choices for u in self.users[c] if u > start), default=None)
        return before[1] if before and after and before[1] == after[1] else None

    def link_order(self, start, choices, where):
        """The choice nearest to this object's .rodata, bracketed by jump tables."""
        at = bisect.bisect_left(self.anchors, (start, 0))
        own = [t for s, t in self.anchors[at:at + 4] if s == start]
        if own:
            low, high = own[0], own[-1]
        elif 0 < at < len(self.anchors):
            low, high = self.anchors[at - 1][1], self.anchors[at][1]
        else:
            return None
        ranked = sorted((max(low - where(c), where(c) - high, 0), c) for c in choices)
        return ranked[0][1] if ranked[1][0] > MARGIN * (ranked[0][0] + NEAR) else None

    def predict(self, field, start):
        choices = self.candidates(field, start)
        if not choices:
            return None, 'no-candidate'
        if 'pool' in field:
            size = len(field['pool']) // 2
            low, high = self.pools[size]
            inside = [c for c in choices if low < c < high]
            return (inside[0], 'constant-pool') if len(inside) == 1 else (None, 'ambiguous')
        if 'bytes' in field and len(field['bytes']) < 8:
            return None, 'short-literal'
        if len(choices) == 1:
            kind = 'import' if (field['kind'], field.get('code')) in self.imports else 'jump-table' if 'jump' in field else 'unique-content'
            return choices[0], kind
        votes = {self.held_out(start, choices): 'held-out-callers'}
        if 'table' in field:
            votes.setdefault(self.link_order(start, choices, lambda c: self.image.relative[c]), 'link-order')
        elif 'bytes' in field:
            votes.setdefault(self.link_order(start, choices, lambda c: c), 'link-order')
        votes.pop(None, None)
        return next(iter(votes.items())) if len(votes) == 1 else (None, 'conflict' if votes else 'ambiguous')


def inputs():
    """Compiler descriptions and the original registry entries, frozen by --collect."""
    symbols = json.loads((HERE / 'symbols.json').read_text(encoding="utf-8"))
    windows = json.loads((HERE / 'previous.json').read_text(encoding="utf-8"))['windows']
    require([w['id'] for w in windows] == [r['id'] for r in symbols['windows']], 'Frozen inputs differ')
    return symbols, windows


def build(image=None):
    image = image or WITNESS.Image()
    symbols, windows = inputs()
    by_id = {w['id']: w for w in windows}
    linker = Linker(image, symbols, windows)
    linker.prepare()
    plans = [[[linker.predict(f, w['start']) for f in o['fields']] for o in r['options']]
             for r, w in zip(symbols['windows'], windows, strict=True)]  # frozen here
    cache, records, refuted, output = {}, [], [], bytearray()
    rules, outcome = collections.defaultdict(collections.Counter), collections.Counter()
    before_total = after_total = shifted = 0
    by_component = collections.defaultdict(collections.Counter)
    for row, window, plan in zip(symbols['windows'], windows, plans, strict=True):
        start, end = window['start'], window['end']
        source = window['source']
        if source['path'] not in cache:
            raw = (ROOT / source['path']).read_bytes()
            cache[source['path']] = bytes.fromhex(raw.decode()) if source['encoding'] == 'hex' else raw
        body = cache[source['path']][source.get('offset', 0):][:end - start]
        require(digest(body) == source['body_sha256'] == row['body_sha256'], 'Archived compiler body changed')
        target = image.body(start, end)
        trials = []
        for option, predictions in zip(row['options'], plan, strict=True):
            linked, left, good, bad = bytearray(body), [], [], []
            for field, (value, rule) in zip(option['fields'], predictions, strict=True):
                at, addend = field['offset'], field['addend']
                require(body[at:at + 4] == bytes(4) and field['kind'] in (2, 4, 9), 'Unexpected relocation')
                if value is not None:
                    struct.pack_into('<i', linked, at, value - (start + at + 4))
                    if linked[at:at + 4] == target[at:at + 4]:
                        good.append({'offset': at, 'destination': value, 'rule': rule})
                        continue
                    linked[at:at + 4] = bytes(4)
                    bad.append({'offset': at, 'destination': value, 'rule': rule})
                left.append({'offset': at, 'width': 4, 'kind': field['kind'], 'addend': addend})
            trials.append((len(good), -len(trials), linked, left, good, bad))
        # Rule accuracy is scored on the registered source only, before any correction.
        for item in trials[0][4]:
            rules[item['rule']]['confirmed'] += 1
        for item in trials[0][5]:
            rules[item['rule']]['refuted'] += 1
        for _, rule in plan[0]:
            if rule in ('ambiguous', 'conflict', 'no-candidate', 'short-literal'):
                rules['unpredicted'][rule] += 1
        _, index, linked, left, good, bad = max(trials, key=lambda t: t[:2])
        index = -index
        if trials[0][5]:
            refuted.append({'id': window['id'], 'fields': trials[0][5], 'resolved_by_replacement': not bad})
            outcome['refuted-resolved' if not bad else 'refuted-open'] += 1
        old = compare(body, target, [{'offset': f['offset'], 'width': 4, 'kind': f['kind'], 'addend': f['addend']}
                                     for f in row['options'][0]['fields']])
        new = compare(bytes(linked), target, left)
        require(old['relocation_qualified'] and new['relocation_qualified'], 'Non-relocation bytes differ')
        for item in good:
            changed = bytearray(linked)
            struct.pack_into('<i', changed, item['offset'], item['destination'] + 8 - (start + item['offset'] + 4))
            require(changed != target and changed[item['offset']:item['offset'] + 4] != target[item['offset']:item['offset'] + 4],
                    'Shift control matched')
            shifted += 1
        if not good:
            outcome['unchanged'] += 1
            continue
        record = {'id': window['id'], 'component': window['component'], 'start': start, 'end': end, 'source_offset': len(output),
                  'unlinked_sha256': digest(body), 'source_body_sha256': digest(bytes(linked)), 'raw_equal': new['raw_equal'],
                  'raw_equal_bytes': [old['raw_equal_bytes'], new['raw_equal_bytes']], 'placed': good, 'relocations': left}
        if index:
            # A refuted unknown_field/unknown_variant callee means the registered type has the
            # wrong kind (struct or enum). Otherwise the census only had a stand-in callee.
            wrong = {f['offset'] for f in trials[0][5]}
            reason = 'kind-corrected' if any(f['offset'] in wrong and re.search('13unknown_field$|15unknown_variant$', f.get('code', ''))
                                             for f in row['options'][0]['fields']) else 'stand-in-replaced'
            record['replacement_source'] = {'reason': reason, 'symbol': row['options'][index]['symbol']}
            outcome[reason] += 1
        outcome['raw-equal' if new['raw_equal'] else 'partial'] += 1
        stats = by_component[window['component']]
        stats.update(windows=1, bytes=end - start, raw_equal_windows=int(new['raw_equal']),
                     gain=new['raw_equal_bytes'] - old['raw_equal_bytes'])
        before_total, after_total = before_total + old['raw_equal_bytes'], after_total + new['raw_equal_bytes']
        records.append(record)
        output += linked
    document = {
        'schema_version': 1, 'work_item': HERE.name, 'target': {'path': WITNESS.TARGET, 'sha256': WITNESS.SHA},
        'summary': {'windows': len(records), 'bytes': len(output), 'raw_equal_bytes': [before_total, after_total],
                    'outcome': dict(sorted(outcome.items())), 'rules': {k: dict(sorted(v.items())) for k, v in sorted(rules.items())},
                    'components': {k: dict(v) for k, v in sorted(by_component.items())},
                    'jump_table_anchors': len(linker.anchors), 'jump_table_order_inversions': linker.inversions,
                    'shift_controls': shifted},
        'refuted_predictions': refuted, 'records': records}
    return document, bytes(output), [by_id[r['id']] for r in records], plans


def registered(base, record, index):
    note = '; operands linked by content and outside callers'
    if 'replacement_source' in record:
        note += ', ' + record['replacement_source']['reason']
    return {**{k: v for k, v in base.items() if k not in ('source', 'evidence', 'relocations', 'boundary_basis')},
            'boundary_basis': base['boundary_basis'] + note,
            'source': {'path': f'{REL}/placed.bin', 'encoding': 'binary', 'offset': record['source_offset'],
                       'body_sha256': record['source_body_sha256']},
            'evidence': f'{REL}/comparison.json',
            'relocations': {'path': f'{REL}/comparison.json', 'pointer': ['records', index, 'relocations']}
            if record['relocations'] else None, 'prior_candidate': base}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--collect', action='store_true', help='freeze previous.json from the current registry')
    parser.add_argument('--write', action='store_true', help='write packet files and update the byte-window registry')
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.collect:
        by_id = {w['id']: w for w in load_registry(ROOT)['windows']}
        rows = [by_id[r['id']] for r in json.loads((HERE / 'symbols.json').read_text(encoding="utf-8"))['windows']]
        require(all(r['relocations'] for r in rows), 'Inputs are already linked')
        (HERE / 'previous.json').write_text(json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':'),
                                                       ensure_ascii=False) + '\n', encoding="utf-8")
    document, output, previous, _ = build()
    text = json.dumps(document, separators=(',', ':')) + '\n'
    if args.write:
        (HERE / 'comparison.json').write_text(text, encoding="utf-8")
        (HERE / 'placed.bin').write_bytes(output)
        WITNESS.update_registry(REL, [
            (r['id'], registered(b, r, i)) for i, (b, r) in enumerate(zip(previous, document['records'], strict=True))])
    elif not args.dry_run:
        require((HERE / 'placed.bin').read_bytes() == output, 'placed.bin differs from the replay')
        require((HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'comparison.json differs from the replay')
    print(json.dumps(document['summary'], indent=1))


if __name__ == '__main__':
    main()
