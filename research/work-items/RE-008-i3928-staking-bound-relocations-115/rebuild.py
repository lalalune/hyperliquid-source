#!/usr/bin/env python3
"""RE-008 #3928: place the relocations of staking windows whose source packets already record every destination.

  rebuild.py            rebuild in memory, run the controls and compare with the committed files
  rebuild.py --write    write placed.bin and comparison.json

The body of each window is the unlinked compiled body its source packet committed. Each relocation record of that
packet, or the entry for the same field in the bindings list beside the records, names the destination its author
identified. The displacement is computed from the record alone:

  slot      the record has a GOT slot: S = slot. The slot's dynamic relocation must resolve to the recorded target.
  field     addend >= 0: the record names the referenced address itself, so S + A = address - 4.
  symbol    all others: S = recorded destination.

  field value = S + A - P

Every destination is checked against ELF metadata, the registry and recorded literals before any placed body is
compared with .text. The node is read as data, never executed.
"""
import argparse
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
NODE = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EVIDENCE = 'research/work-items/RE-008-i3928-staking-bound-relocations-115/comparison.json'
WINDOWS = (
    0x1802e30, 0x182ac30, 0x1830030, 0x18a2700, 0x1d793e0, 0x241d7d0, 0x25d96a0, 0x26a7330, 0x276c110,
    0x276c9d0, 0x27716f0, 0x282fc30, 0x2bdb230, 0x2c68bb0, 0x2c791d0, 0x2c7a9d0, 0x2c7b0b0, 0x2fb0a00,
    0x2fba770, 0x2fbed60, 0x2fc6fe0, 0x2fd5ee0, 0x3676a30, 0x36908d0, 0x36c7110, 0x36c7b30, 0x36c7f70,
    0x36c8430, 0x36c8780, 0x36cab90, 0x36cb770, 0x37c0a80, 0x38781c0, 0x3878630, 0x3bcb550, 0x3bcb810,
    0x3bcb9a0, 0x3bcbde0, 0x3bcbf70, 0x3bcc180, 0x3bcc2e0, 0x3bcc440, 0x3bcc5b0, 0x3be6f50, 0x3c33520,
    0x3c33f10, 0x3c348b0, 0x3c34fd0, 0x3c35a10, 0x3c35fe0, 0x3c36ba0, 0x3c374e0, 0x3c37ae0, 0x3c38360,
    0x3c38550, 0x3c38a80, 0x3c390c0, 0x3c39420, 0x3c397b0, 0x3c39cf0, 0x3c3a010, 0x3c3a0b0, 0x3c3a290,
    0x3c3a3f0, 0x3c3a700, 0x3c3ae00, 0x3c3b2b0, 0x3c3b8e0, 0x3c3bbd0, 0x3c3bf50, 0x3c3c260, 0x3c3cfc0,
    0x3c3d240, 0x3c3f420, 0x3c3f5a0, 0x3c3f780, 0x3cec4e0, 0x3d5d540, 0x3d5dfb0, 0x3d66500, 0x3d6e9d0,
    0x3daca10, 0x3dbfff0, 0x3dc9ec0, 0x3dd9480, 0x3ef45b0, 0x41516c0, 0x4159450, 0x41730d0, 0x420bba0,
    0x4221510, 0x4221a90, 0x4221ca0, 0x4221f40, 0x4224b30, 0x422a630, 0x422abf0, 0x422c320, 0x434f110,
    0x434f290, 0x454eeb0, 0x454f870, 0x46f40b0, 0x4802370, 0x48045b0, 0x480c840, 0x4d909b0, 0x518bd50,
    0x518c000, 0x518c2b0, 0x5363ff0, 0x55f4020, 0x55feb90, 0x55fedb0, 0x5611d80, 0x5b06d30, 0x5b07530,
    0x5b07650, 0x3c3d480,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def number(value):
    if isinstance(value, str):
        return int(value, 16) if value.startswith('0x') else None
    return value if type(value) is int else None


class Node:
    def __init__(self, root):
        self.data = (root / NODE).read_bytes()
        if not (sha(self.data) == SHA256):
            raise AssertionError('target digest')
        off, = struct.unpack_from('<Q', self.data, 40)
        count, names = struct.unpack_from('<HH', self.data, 60)
        rows = [struct.unpack_from('<IIQQQQIIQQ', self.data, off + 64 * i) for i in range(count)]
        self.sections = {self.text_at(rows[names][4] + r[0]): (r[3], r[4], r[5]) for r in rows}
        dynsym, dynstr = self.sections['.dynsym'][1], self.sections['.dynstr'][1]
        self.dynamic = {}
        for table in ('.rela.dyn', '.rela.plt'):
            _, at, size = self.sections[table]
            for i in range(at, at + size, 24):
                where, info, addend = struct.unpack_from('<QQq', self.data, i)
                name, = struct.unpack_from('<I', self.data, dynsym + 24 * (info >> 32))
                self.dynamic[where] = (info & 0xffffffff, addend, self.text_at(dynstr + name) if info >> 32 else '')

    def text_at(self, at):
        return self.data[at:self.data.index(b'\0', at)].decode()

    def section(self, va):
        return next((n for n, (a, _, s) in self.sections.items() if a and a <= va < a + s), None)

    def body(self, start, end):
        va, off, _ = self.sections['.text']
        return self.data[start - va + off:end - va + off]

    def bytes_at(self, va, size):
        a, off, _ = self.sections[self.section(va)]
        return self.data[va - a + off:va - a + off + size]

    def slot(self, va):
        """What a GOT slot holds after loading: a function address or an imported name."""
        kind, addend, name = self.dynamic[va]
        if not (kind in (6, 8)):
            raise AssertionError(f'{va:x}: dynamic relocation type {kind}')
        return name if kind == 6 else addend

    def plt(self, va):
        """Imported name behind a PLT entry: its first jmp [rip+d] names the slot."""
        code = self.bytes_at(va, 16)
        at = code.index(b'\xff\x25')
        return self.dynamic[va + at + 6 + struct.unpack_from('<i', code, at + 2)[0]][2]


def load(root):
    main = json.loads((root / 'research/byte-windows.json').read_text())
    rows = {}
    for path in ['research/byte-windows.json'] + main['shards']:
        for w in json.loads((root / path).read_text()).get('windows', []):
            if w['target'] == 'node115':
                rows[w['start']] = w
    return rows


def original(row):
    """The row as its source packet registered it, also after this packet replaced it."""
    while row['evidence'] == EVIDENCE:
        row = {**{k: v for k, v in row.items() if k not in ('prior_candidate', 'relocations')}, **row['prior_candidate']}
    return row


def pointed(documents, root, ref):
    """(owner, value) of a path and pointer reference."""
    if ref['path'] not in documents:
        documents[ref['path']] = json.loads((root / ref['path']).read_text())
    owner, value = None, documents[ref['path']]
    for key in ref['pointer']:
        owner, value = value, value[key]
    return owner, value


def merged(owner, records):
    """The relocation records, completed from the bindings list of the same window; None if one names no destination."""
    listed = owner.get('bindings') or owner.get('references') or () if isinstance(owner, dict) else ()
    bindings, out = {b['offset']: b for b in listed}, []
    for r in [records] if isinstance(records, dict) else records:
        if not {'destination', 'target', 'slot'} & set(r):
            b = bindings.get(r['offset'], {})
            named = [b[k] for k in ('destination', 'target', 'node') if k in b]
            if not named:
                return None
            r = {**r, **{k: b[k] for k in ('slot',) if k in b}, 'destination': named[0]}
        out.append(r)
    return out


def recorded(documents, root, row):
    """The newest row in the prior_candidate chain whose records name every destination."""
    while True:
        if row.get('relocations'):
            records = merged(*pointed(documents, root, row['relocations']))
            if records:
                return row, records
        prior = row['prior_candidate']
        if set(prior) == {'path', 'pointer'}:
            prior = pointed(documents, root, prior)[1]
        row = {**{k: v for k, v in row.items() if k not in ('prior_candidate', 'relocations')}, **prior}


def destination(node, rows, r):
    """(S + A, rule, check) of one relocation record, without reading the instruction it patches."""
    addend = r['addend']
    want = r.get('destination', r.get('target'))
    named = number(want)
    slot = number(r.get('slot'))
    if slot is not None:
        holds = node.slot(slot)
        if not (holds == (want if named is None else named)):
            raise AssertionError(f'slot {slot:x} holds {holds}')
        return slot + addend, 'slot', 'got-slot-resolves-to-recorded-target'
    if not (named is not None):
        raise AssertionError(f'no recorded address: {r}')
    section, rule = node.section(named), 'symbol'
    value = named + addend
    if addend >= 0:
        rule, value = 'field', named - 4
    if section == '.text':
        if not (rule == 'symbol' and named in rows):
            raise AssertionError(f'{named:x}: not the start of a registered function window')
        check = 'registered-function-start'
    elif section == '.plt':
        name = node.plt(named)
        if not (name and name == r.get('symbol', name).split('@')[0]):
            raise AssertionError(f'{named:x}: PLT entry of {name}, not {r["symbol"]}')
        check = 'plt-name' if 'symbol' in r else 'plt-import'
    elif section == '.got':
        holds = node.slot(named)
        target = number(r.get('got_target'))
        if not (target is None or holds == target):
            raise AssertionError(f'{named:x}: slot holds {holds}')
        known = isinstance(holds, str) and holds or holds in rows
        place = None if known else node.section(holds)
        if not (known or place in ('.text', '.data', '.bss', '.data.rel.ro', '.rodata')):
            raise AssertionError(f'{named:x}: slot holds {holds:x}')
        check = 'got-slot-resolves-to-function' if known else 'got-slot-resolves-to-' + (
            'unregistered-code' if place == '.text' else 'data-object')
    elif section in ('.rodata', '.data.rel.ro', '.data', '.bss'):
        check = 'recorded-by-source-packet'
        if isinstance(r.get('literal'), str) and section == '.rodata':
            text = r['literal'].encode()
            if node.bytes_at(named, len(text)) == text:
                check = 'literal-bytes'
    else:
        raise AssertionError(f'{named:x}: unexpected section {section}')
    return value, rule, check


def stored(root, row):
    source = row['source']
    blob = (root / source['path']).read_bytes()
    if source.get('encoding') == 'hex':
        blob = bytes.fromhex(''.join(blob.decode().split()))
    begin = source.get('offset', 0)
    body = blob[begin:begin + row['end'] - row['start']]
    if not (sha(body) == source['body_sha256']):
        raise AssertionError(hex(row['start']))
    return body


def equal_before(root, row, target):
    return sum(a == b for a, b in zip(stored(root, row), target))


def build(root):
    node, rows = Node(root), load(root)
    documents, planned = {}, []
    for start in WINDOWS:
        current = original(rows[start])
        row, records = recorded(documents, root, current)
        body = stored(root, row)
        if not (row['component'] == 'staking'):
            raise AssertionError(hex(start))
        placed, fields = bytearray(body), []
        for r in records:
            if not (r.get('width', 4) == 4):
                raise AssertionError(r)
            value, rule, check = destination(node, rows, r)
            struct.pack_into('<i', placed, r['offset'], value - start - r['offset'])
            fields.append((r['offset'], rule, check))
        if not (len({f[0] for f in fields}) == len(fields)):
            raise AssertionError(f'{start:x}: repeated field')
        planned.append((current, row, body, bytes(placed), fields))
    # Only from here on is the .text of these windows read.
    out, blob, controls, checks, rules = [], bytearray(), Counter(), Counter(), Counter()
    for current, row, body, placed, fields in planned:
        start, end = row['start'], row['end']
        target = node.body(start, end)
        if not (sha(target) == row['target_body_sha256']):
            raise AssertionError(hex(start))
        wrong = [f'+{o:#x}' for o, _, _ in fields if placed[o:o + 4] != target[o:o + 4]]
        if not (placed == target):
            raise AssertionError(f'{start:#x}: placed body differs, fields {wrong}')
        for at, _, _ in fields:
            bad = bytearray(placed)
            struct.pack_into('<i', bad, at, struct.unpack_from('<i', placed, at)[0] + 8)
            controls['moved_destination_rejected'] += bad != target
        flipped = bytearray(placed)
        free = next(i for i in range(len(placed)) if not any(o <= i < o + 4 for o, _, _ in fields))
        flipped[free] ^= 1
        controls['changed_instruction_byte_rejected'] += flipped != target
        shifted = bytearray(placed)
        for at, _, _ in fields:
            struct.pack_into('<i', shifted, at, struct.unpack_from('<i', placed, at)[0] - 4)
        controls['window_moved_by_4_rejected'] += shifted != target
        checks.update(f[2] for f in fields)
        rules.update(f[1] for f in fields)
        out.append(dict(id=row['id'], start=start, end=end, replaced_evidence=current['evidence'],
                        replaced_body_sha256=current['source']['body_sha256'], source_evidence=row['evidence'],
                        source_body_sha256=sha(body), body_sha256=sha(placed), offset=len(blob),
                        relocations=len(fields),
                        raw_equal_bytes_before=equal_before(root, current, target), raw_equal_bytes=end - start))
        blob += placed
    fields = sum(w['relocations'] for w in out)
    if not (controls == {'moved_destination_rejected': fields, 'changed_instruction_byte_rejected': len(out),
                        'window_moved_by_4_rejected': len(out)}):
        raise AssertionError(controls)
    before = sum(w['raw_equal_bytes_before'] for w in out)
    return dict(target_sha256=SHA256, component='staking', issue=3928, windows=len(out), bytes=len(blob),
                raw_equal_bytes_before=before, raw_equal_bytes_gain=len(blob) - before, relocations_placed=fields,
                placed_by_rule=dict(sorted(rules.items())), destination_checks=dict(sorted(checks.items())),
                controls=dict(sorted(controls.items())), placed_sha256=sha(bytes(blob)), records=out), bytes(blob)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--root', type=Path, default=HERE.parents[2] if len(HERE.parents) > 2 else None)
    a = ap.parse_args()
    report, blob = build(a.root)
    text = json.dumps(report, indent=1) + '\n'
    if a.write:
        (HERE / 'placed.bin').write_bytes(blob)
        (HERE / 'comparison.json').write_text(text)
    else:
        if not ((HERE / 'placed.bin').read_bytes() == blob):
            raise AssertionError('placed.bin differs')
        if not ((HERE / 'comparison.json').read_text() == text):
            raise AssertionError('comparison.json differs')
    print(json.dumps({k: v for k, v in report.items() if k != 'records'}, indent=1))


if __name__ == '__main__':
    sys.exit(main())
