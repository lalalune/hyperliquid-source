#!/usr/bin/env python3
"""Compare the data that link-packet bodies point at with what the build says it is.

The three link packets (RE-007-alt-serde-visitor-links, RE-010-i3919-exchange-decoder-links,
RE-010-i3919-exchange-reader-links) describe/ here (the RE-008 pair-contexts and walked-map harnesses) and describe2/
(the RE-009 owned-tree-map-readers harness) record in symbols.json, for every relocation field of a
rebuilt body, what the compiled object says the field refers to: jump-table arms, literal
bytes, 16-byte constants, string-slice tables, panic Locations and vtables with the bodies of
the functions they name. This script reads the destination of each data field from the node
operand (P + 4 + rel32, the rule extract.py uses for the object side) and compares the node
data there with the build description. The pairing of field and object comes from the node;
the expected content comes from the build.

  python3 link_data.py            write link-data.json
  python3 link_data.py --check    recompute and compare with the committed file
  python3 link_data.py --verify   recompute and print the summary only
"""
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
PACKETS = ('RE-007-alt-serde-visitor-links', 'RE-010-i3919-exchange-decoder-links',
           'RE-010-i3919-exchange-reader-links', 'RE-010-i3919-exchange-data-inventory/describe',
           'RE-010-i3919-exchange-data-inventory/describe2')


class Elf:
    def __init__(self, path):
        self.data = d = path.read_bytes()
        shoff, = struct.unpack_from('<Q', d, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3a)
        heads = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
        names = heads[shstrndx][4]
        self.sections = {}
        for h in heads:
            name = d[names + h[0]:d.index(b'\0', names + h[0])].decode()
            if h[1] != 8:
                self.sections[name] = (h[3], h[4], h[5])
        self.relative = {}
        _, off, size = self.sections['.rela.dyn']
        for i in range(0, size, 24):
            where, info, add = struct.unpack_from('<QQq', d, off + i)
            if info & 0xffffffff == 8:
                self.relative[where] = add

    def read(self, va, n):
        for addr, off, size in self.sections.values():
            if addr and addr <= va < addr + size:
                o = off + va - addr
                return self.data[o:o + n]
        raise KeyError(hex(va))


def code_equal(elf, target, body):
    masked = bytearray(elf.read(target, len(body['masked']) // 2))
    for f in body['fields']:
        masked[f:f + 4] = bytes(4)
    return masked.hex() == body['masked']


def check_field(elf, field, node_at, start, bodies):
    """Return (kind, length, expected bytes or None, verdict, note)."""
    if 'jump' in field:
        cells = field['jump']
        n = max(c for c, _ in cells) + 4
        want = bytearray(elf.read(node_at, n))
        for c, arm in cells:
            struct.pack_into('<i', want, c, start + arm - node_at)
        ok = bytes(want) == elf.read(node_at, n)
        return 'jump table', n, bytes(want), 'equal' if ok else 'differs', f'{len(cells)} cells'
    if 'pool' in field:
        want = bytes.fromhex(field['pool'])
        return 'constant', len(want), want, 'equal' if elf.read(node_at, len(want)) == want else 'differs', ''
    if 'bytes' in field:
        want = bytes.fromhex(field['bytes'])
        same = 0
        node = elf.read(node_at, len(want))
        while same < len(want) and node[same] == want[same]:
            same += 1
        return 'literal', len(want), want, 'equal' if same == len(want) else 'prefix', f'{same} leading bytes equal'
    if 'table' in field:
        strings, bad = field['table'], 0
        for i, s in enumerate(strings):
            slot = node_at + 16 * i
            target = elf.relative.get(slot)
            size, = struct.unpack_from('<Q', elf.read(slot + 8, 8))
            if target is None or size != len(s.encode()) or elf.read(target, size) != s.encode():
                bad += 1
        return 'string table', 16 * len(strings), None, 'equal' if not bad else 'differs', f'{len(strings)} strings, {bad} differ'
    if 'location' in field:
        crate, path, line, column = field['location']
        target = elf.relative.get(node_at)
        size, nl, nc = struct.unpack_from('<QII', elf.read(node_at + 8, 16))
        text = elf.read(target, size).decode('utf-8', 'replace') if target is not None else ''
        found = re.search(r'^.*/([^/]+?)(?:-\d[^/]*)?/(src/.+\.rs)$', text)
        ok = bool(found) and [found[1], found[2], nl, nc] == [crate, path, line, column]
        return 'panic location', 24, None, 'equal' if ok else 'differs', text[-60:]
    if 'object' in field:
        raw = bytes.fromhex(field['object'])
        node = bytearray(elf.read(node_at, len(raw)))
        bad = other = 0
        for at, what in field['pointers']:
            node[at:at + 8] = bytes(8)
            target = elf.relative.get(node_at + at)
            if target is None:
                bad += 1
            elif 'body' in what:
                bad += not code_equal(elf, target, bodies[what['body']])
            elif 'bytes' in what:
                want = bytes.fromhex(what['bytes'])
                bad += elf.read(target, len(want)) != want
            else:
                other += 1
        plain_bad = sum(a != b for a, b in zip(node, raw))
        verdict = 'differs' if bad or plain_bad else 'equal' if not other else 'pointers not compared'
        return ('vtable or object', len(raw), None, verdict,
                f'{len(field["pointers"])} pointers, {bad} differ, {other} not compared, {plain_bad} plain bytes differ')
    return None


def collect():
    elf = Elf(NODE)
    rows = []
    for packet in PACKETS:
        doc = json.loads((ROOT / 'research/work-items' / packet / 'symbols.json').read_text())
        frozen = json.loads((ROOT / 'research/work-items' / packet / 'previous.json').read_text())['windows']
        for win, w in zip(doc['windows'], frozen, strict=True):
            assert win['id'] == w['id'], w['id']
            if not win['options']:
                continue
            start = w['start']
            body = elf.read(start, w['end'] - start)
            fields = win['options'][0]['fields']
            same = [all(o['fields'][i] == f for o in win['options']) if all(len(o['fields']) == len(fields) for o in win['options']) else False
                    for i, f in enumerate(fields)]
            for i, field in enumerate(fields):
                if field.get('kind') != 2 or field['offset'] + 4 > len(body):
                    continue
                rel, = struct.unpack_from('<i', body, field['offset'])
                node_at = start + field['offset'] + 4 + rel
                try:
                    got = check_field(elf, field, node_at, start, doc['bodies'])
                except (KeyError, struct.error):
                    got = ('unreadable', 0, None, 'differs', '')
                if got is None:
                    continue
                kind, n, want, verdict, note = got
                if not same[i]:
                    verdict, note = 'options disagree', note
                rows.append(dict(packet=packet, window=win['id'], start=start, offset=field['offset'], address=node_at,
                                 kind=kind, length=n, verdict=verdict, note=note,
                                 expected_sha256=hashlib.sha256(want).hexdigest() if want is not None else None))
    rows.sort(key=lambda r: (r['address'], r['window'], r['offset']))
    return rows


def summary(rows):
    out = collections.defaultdict(lambda: collections.Counter())
    for r in rows:
        out[(r['kind'], r['verdict'])]['fields'] += 1
    return {f'{k} / {v}': dict(c) for (k, v), c in sorted(out.items())}


def main():
    rows = collect()
    doc = {'schema_version': 1, 'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
           'packets': list(PACKETS), 'summary': summary(rows), 'fields': rows}
    text = json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n'
    path = HERE / 'link-data.json'
    if '--verify' in sys.argv:
        print(json.dumps(doc['summary'], sort_keys=True))
        return 0
    if '--check' in sys.argv:
        ok = path.read_text() == text
        print('check', 'equal' if ok else 'DIFFERS')
        return 0 if ok else 1
    path.write_text(text)
    print(json.dumps(doc['summary'], indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
