#!/usr/bin/env python3
"""Point the last six open transport rows of node #115 at the bodies of RE-006 waves 7, 9, 10 and 11 (#3911).

  verify.py [--check] [--self-test]   compare the bodies with #115 and derive their fields a second time (no compiler)
  verify.py --write                   write rows.json
  verify.py --apply                   change the registry rows (only inside work/four/land.sh)

#115 is parsed, never run. The second derivation blanks each of the six windows before it reads anything.
"""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2] if HERE.parent.name == 'work-items' else HERE.parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

ITEMS = 'research/work-items/'
REL = ITEMS + HERE.name
INDEX = 'research/byte-windows.json'
WAVE = ITEMS + 'RE-006-node115-transport-4of4-dec24-raw-equal-wave'
MAKER, VISITOR = 0x4784130, 0x480c6f0
WAVES = {0x1505980: 10, 0x17409d0: 10, 0x4773ef0: 9, MAKER: 10, VISITOR: 11, 0x50df4c0: 7}
# savep closure: (MessagePack closure of the same writers, one writer that calls both)
SAVEP = {0x1505980: (0x15058c0, 0x1504330), 0x17409d0: (0x1740910, 0x1740650),
         0x4773ef0: (0x4773fc0, 0x4773b90), 0x50df4c0: (0x50df400, 0x50dd6e0)}
MESSAGE = b'\x06savep \xc0\x02: \xc0\0'
NAMED = {39: 0x5c54b60, 103: 0x635de30, 130: 0x635de30, 160: 0x635de30, 194: 0x1680cab}  # GOT fields: registered function of the name
EXPECTED = b'struct AlertConfig with 1 element'
LABELS = {0x1505980: 'JSON error closure " savep path: err" of the state writer (0x1505980)',
          0x17409d0: 'JSON error closure " savep path: err" of the state writer (0x17409d0)',
          0x4773ef0: 'JSON error closure " savep path: err" of the IP alert configuration writer (0x4773ef0)',
          0x50df4c0: 'JSON error closure " savep path: err" of the state writer (0x50df4c0)',
          MAKER: 'IP RateBuckets constructor (0x4784130)',
          VISITOR: 'serde derive visit_seq of AlertConfig over a byte sequence (0x480c6f0)'}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
require = unwind.require


def stored(name):
    return (ROOT / name).read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def masked(code, offsets):
    code = bytearray(code)
    for at in offsets:
        code[at:at + 4] = bytes(4)
    return bytes(code)


def operands(code, start):
    """{offset: destination} of rip-relative operands and of direct branches that leave the body."""
    out = {}
    for i in MD.disasm(bytes(code), start):
        at = i.address - start
        if i.disp_offset and 'rip' in i.op_str:
            out[at + i.disp_offset] = i.address + i.size + i.disp
        elif i.imm_offset and i.imm_size == 4 and (i.group(2) or i.group(7)) and not start <= i.operands[0].imm < start + len(code):
            out[at + i.imm_offset] = i.operands[0].imm
    return out


def theirs():
    """start -> compiled body, [offset, destination, rule], placed body, and where they are stored."""
    out = {}
    for wave in sorted(set(WAVES.values())):
        rows, at = json.loads(stored(f'{WAVE}{wave}/records.json')), 0
        placed = stored(f'{WAVE}{wave}/placed.bin')
        for i, r in enumerate(rows):
            start = int(r['start'], 16)
            if WAVES.get(start) == wave:
                out[start] = {'body': bytes.fromhex(r['body']), 'placed': placed[at:at + r['bytes']], 'path': f'{WAVE}{wave}/placed.bin',
                              'offset': at, 'records': f'{WAVE}{wave}/records.json', 'record': i,
                              'fields': [[f['offset'], f['to'] if 'to' in f else f['value'] + 4, f['rule']] for f in r['fields']]}
            at += r['bytes']
    require(set(out) == set(WAVES), 'bodies')
    return out


class Node:
    """#115; `blank` is the image without the six windows."""

    def __init__(self):
        self.target = unwind.load_target()
        self.text, data = self.target.secs['.text'], bytearray(self.target.data)
        for start in WAVES:
            at, size = self.text['offset'] + start - self.text['address'], self.target.fdes[start]['end'] - start
            data[at:at + size] = b'\xcc' * size
        self.blank = bytes(data)
        s = self.target.secs['.rela.dyn']
        self.pointers = {slot: add for slot, info, add in struct.iter_unpack('<QQq', self.blank[s['offset']:s['offset'] + s['size']])
                         if info & 0xffffffff == 8}

    def body(self, start):
        at = self.text['offset'] + start - self.text['address']
        return self.blank[at:at + self.target.fdes[start]['end'] - start]

    def read(self, va, size):
        s = next(s for s in self.target.secs.values() if s['address'] and s['address'] <= va < s['address'] + s['size'])
        return self.blank[s['offset'] + va - s['address']:][:size]

    def copies(self, code, offsets):
        want = masked(code, offsets)
        return [va for va, f in self.target.fdes.items() if f['end'] - va == len(code) and va not in WAVES and
                masked(self.body(va), offsets) == want]

    def slots(self, section):
        s = self.target.secs[section]
        return {slot: to for slot, to in self.pointers.items() if s['address'] <= slot < s['address'] + s['size']}


def savep(node, start, rmp_pointer):
    """The twelve fields, from the MessagePack closure of the same writer and from names. See README."""
    twin, writer = SAVEP[start]
    calls = operands(node.body(writer), writer).values()
    require(start in calls and twin in calls, f'{writer:#x} does not call both closures')
    there = operands(node.body(twin), twin)
    pointer = 123 in there
    require(rmp_pointer == pointer, 'form of the closure')
    ro = node.target.secs['.rodata']
    at = node.blank.find(MESSAGE, ro['offset'], ro['offset'] + ro['size'])
    require(at > 0 and node.blank.find(MESSAGE, at + 1, ro['offset'] + ro['size']) < 0, 'the message occurs once')
    got = {}
    for slot, to in node.slots('.got').items():
        got.setdefault(to, []).append(slot)
    reader = 0x47739c0 if pointer else 0x50dd610  # from_str error closure of a reader in the same form, matched by earlier packets
    model = operands(node.body(reader), reader)[180]  # its drop of serde_json::Error
    code = node.body(model)
    drops = node.copies(code, operands(code, model))
    out = {19: there[18], 51: ro['address'] + at - ro['offset'], 61: there[57], 114: there[123 if pointer else 120],
           168: there[175 if pointer else 172], 188: there[175 if pointer else 172], 180: min(drops, key=lambda va: abs(va - start))}
    require(there[47] == out[51], 'the two closures share the message')
    for field, function in NAMED.items():
        out[field], = got[function]
    return out


def location(node, fields):
    """+528 of the constructor: the function.rs 250:5 copy next to its other .data.rel.ro constants."""
    slots = node.slots('.data.rel.ro')
    copies = []
    for slot, to in slots.items():
        size, line, column = struct.unpack('<QII', node.read(slot + 8, 16))
        if (line, column) == (250, 5) and size < 300 and node.read(to, size).endswith(b'/library/core/src/ops/function.rs'):
            copies.append(slot)
    s = node.target.secs['.data.rel.ro']
    others = [to for at, to, _ in fields if at != 528 and s['address'] <= to < s['address'] + s['size']]
    require(len(copies) == 3 and len(others) > 5, 'copies of the Location')
    return {528: min(copies, key=lambda c: min(abs(c - o) for o in others))}


def visitor(node, body, offsets):
    """The fields of visit_seq as in the nearest function with the same code; the text by its content."""
    twin = min(node.copies(body, offsets), key=lambda va: abs(va - VISITOR))
    out = {at: to for at, to in operands(node.body(twin), twin).items() if at in offsets}
    texts = [slot for slot, to in node.slots('.data.rel.ro').items() if
             struct.unpack('<Q', node.read(slot + 8, 8))[0] == len(EXPECTED) and node.read(to, len(EXPECTED)) == EXPECTED]
    out[60] = min(texts, key=lambda slot: abs(slot - out[60]))
    return out


def second(node, start, row):
    offsets = [f[0] for f in row['fields']]
    if start in SAVEP:
        return savep(node, start, row['body'][109:113] == b'\x49\x8d\x7e\x08')
    return location(node, row['fields']) if start == MAKER else visitor(node, row['body'], offsets)


def compute(node, rows):
    out = []
    for start, row in rows.items():
        body, size = row['body'], node.target.fdes[start]['end'] - start
        require(len(body) == len(row['placed']) == size, f'{start:#x}: extent')
        want = node.target.body(start, size)
        require(row['placed'] == want, f'{start:#x}: placed body differs from #115')
        code = operands(want, start)
        filled = bytearray(body)
        for at, to, _ in row['fields']:
            require(body[at:at + 4] == bytes(4), f'{start:#x}+{at}: field is not empty in the compiled body')
            if start == MAKER and at == 195:  # thread-local offset, not an address; the linker rewrote the instruction
                require(body[192:195] == b'\x4c\x8b\x2d', 'mov r13, [rip + slot]')
                filled[192:199] = b'\x49\xc7\xc5' + struct.pack('<i', to)  # mov r13, offset
                continue
            require(code.get(at) == to, f'{start:#x}+{at}: destination')
            filled[at:at + 4] = struct.pack('<i', to - start - at - 4)
        require(bytes(filled) == want, f'{start:#x}: bytes outside the listed fields')
        again = second(node, start, row)
        have = {at: to for at, to, _ in row['fields']}
        require(all(have[at] == to for at, to in again.items()), f'{start:#x}: the second derivation disagrees')
        if start != MAKER:
            require(set(again) == set(have), f'{start:#x}: fields')
        read = [at for at, _, rule in row['fields'] if rule == 'read']
        out.append({'start': f'{start:#x}', 'end': f'{start + size:#x}', 'raw_equal_bytes': byte_progress.compare(row['placed'], want, [])['raw_equal_bytes'],
                    'path': row['path'], 'offset': row['offset'], 'body_sha256': sha(row['placed']), 'records': row['records'], 'record': row['record'],
                    'fields': [[at, f'{to:#x}', rule] for at, to, rule in row['fields']], 'read_from_115': read, 'derived_again': sorted(again)})
    return {'target_sha256': unwind.SHA256, 'windows': out}


def summary(doc):
    w = doc['windows']
    return {'windows': len(w), 'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in w), 'fields': sum(len(r['fields']) for r in w),
            'read_from_115': {r['start']: r['read_from_115'] for r in w if r['read_from_115']}, 'derived_again_here': sum(len(r['derived_again']) for r in w)}


def self_test(node, rows):
    def change(start, key, at, value):
        def damage(r):
            r[start][key][at] = value(r[start][key][at]) if key == 'fields' else value
        return damage

    def flip(start, key, at):
        def damage(r):
            b = bytearray(r[start][key])
            b[at] ^= 1
            r[start][key] = bytes(b)
        return damage
    cases = [flip(s, k, at) for s in WAVES for k in ('body', 'placed') for at in (0, 40, 99)]
    cases += [change(s, 'fields', i, lambda f: [f[0], f[1] ^ 16, f[2]]) for s in SAVEP for i in range(12)]
    cases += [change(VISITOR, 'fields', i, lambda f: [f[0], f[1] ^ 16, f[2]]) for i in range(5)]
    cases += [lambda r, s=s: r[s]['fields'].pop() for s in WAVES]
    cases += [lambda r, s=s, t=t: r.update({s: r[t]}) for s, t in ((0x4773ef0, 0x50df4c0), (0x1505980, 0x17409d0))]
    for i, damage in enumerate(cases):
        bad = copy.deepcopy(rows)
        damage(bad)
        try:
            compute(node, bad)
        except (ValueError, KeyError):
            continue
        raise SystemExit(f'control {i} accepted')
    # The second derivation must not follow the stored values: the wrong MessagePack closure gives other destinations.
    keep = dict(SAVEP)
    try:
        SAVEP[0x1505980] = keep[0x17409d0]
        compute(node, {0x1505980: rows[0x1505980]})
        raise SystemExit('control accepted: closure of another writer')
    except ValueError:
        pass
    finally:
        SAVEP.update(keep)
    print(f'self-test: {len(cases) + 1} corruptions rejected')


def apply():
    """Main's row stays whole in prior_candidate. Owner and tag are taken from main."""
    require(HERE == (ROOT / REL).resolve(), 'apply only from ' + REL)
    doc = {int(w['start'], 16): w for w in json.loads((HERE / 'rows.json').read_text())['windows']}
    index, docs, seen = json.loads((ROOT / INDEX).read_text()), {}, set()
    for path in [INDEX, *index['shards']]:
        if not (ROOT / path).is_file():
            continue
        shard = index if path == INDEX else json.loads((ROOT / path).read_text())
        for n, old in enumerate(shard['windows']):
            w = doc.get(old['start']) if old['target'] == 'node115' else None
            if w is None:
                continue
            require(old['start'] not in seen and old['end'] == int(w['end'], 16), f"{w['start']}: window")
            seen.add(old['start'])
            if old['evidence'] == REL + '/rows.json':
                continue
            shard['windows'][n] = {
                **{k: v for k, v in old.items() if k not in ('relocations', 'prior_candidate', 'comparison_mode')}, 'label': LABELS[old['start']],
                'source_kind': 'first-party clean-room rebuild, plain rustc 1.95.0 ThinLTO', 'evidence': REL + '/rows.json',
                'boundary_basis': 'Complete .eh_frame .text FDE; compiled body and field destinations of ' + w['records'].split('/')[2],
                'source': {'path': w['path'], 'encoding': 'binary', 'offset': w['offset'], 'length': old['end'] - old['start'], 'body_sha256': w['body_sha256']},
                'prior_candidate': old}
            docs[path] = shard
    require(seen == set(doc), 'a window has no row')
    for name in {REL + '/rows.json', *(w[k] for w in doc.values() for k in ('path', 'records'))}:
        index['evidence_sha256'][name] = sha(stored(name))
    for path in sorted({*docs, INDEX}, key=lambda p: p == INDEX):
        text = (ROOT / path).read_text()
        second_line = text.split('\n', 2)[1] if '\n' in text else ''
        indent = len(second_line) - len(second_line.lstrip())
        style = {'indent': indent} if indent else {'separators': (',', ':')}
        new = json.dumps(docs.get(path, index), ensure_ascii=text.isascii(), **style) + ('\n' if text.endswith('\n') else '')
        if path != INDEX and path in index['evidence_sha256']:
            require(index['evidence_sha256'][path] == sha(text.encode()), path + ': pinned digest')
            index['evidence_sha256'][path] = sha(new.encode())
        (ROOT / path).write_text(new)
    print('registry: changed', ', '.join(sorted(docs)))


def main(argv):
    if argv[:1] == ['--apply']:
        return apply()
    node, rows = Node(), theirs()
    doc = compute(node, rows)
    if argv[:1] == ['--write']:
        (HERE / 'rows.json').write_text(json.dumps(doc, indent=1) + '\n')
    require(json.loads((HERE / 'rows.json').read_text()) == json.loads(json.dumps(doc)), 'rows.json')
    print('check passed:', json.dumps(summary(doc)))
    if '--self-test' in argv:
        self_test(node, rows)
    return None


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
