#!/usr/bin/env python3
"""The spot outcome negate plan at 0x3c01a40 against node #115, bytes, fields, unwind and referents.

  compare.py --check             recompute every number of records.json from body.bin and the node
  compare.py --objects DIR...    also extract the bodies, callees and data from fresh builds and compare them with records.json
  compare.py --objects DIR --write     store body.bin, records.json and placed.bin
  compare.py --registry          show the registered window or import behind every destination

Both ELF files are read as data. Nothing is executed.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get('HL_ROOT', HERE.parents[2]))
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from unwind_compare_115 import FIELDS, Object, load_target, program_end, require  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# (start, end, part of the compiled symbol)
FUNCTIONS = [(0x3c01a40, 0x3c02183, 'Registry6negate')]
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL'}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def h(b):
    return sha256(b).hexdigest()


def plain(name):
    """A symbol without rustc's crate hashes and LLVM's suffix, which change with the build folder."""
    name = re.sub(r'\.llvm\.\d+$', '', name)
    name = re.sub(r'Cs[0-9A-Za-z]+_(?=\d)', 'C', name)
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', name)


class Node:
    def __init__(self):
        self.im = load_target()
        self.data = self.im.data
        self.secs = [s for s in self.im.secs.values() if s['address'] and s['type'] != 8]
        self.bss = [s for s in self.im.secs.values() if s['address'] and s['type'] == 8]
        dynamic = [name for name, _, _ in self.im._symtab('.dynsym', '.dynstr')]
        self.imports = {}
        for name, kind in (('.rela.dyn', 6), ('.rela.plt', 7)):  # GLOB_DAT, JUMP_SLOT
            rela = self.im.secs[name]
            self.imports.update({at: dynamic[info >> 32] for at, info, add in struct.iter_unpack(
                '<QQq', self.data[rela['offset']:rela['offset'] + rela['size']]) if info & 0xffffffff == kind and not add})

    def read(self, va, size):
        for s in self.secs:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'{va:#x} is in no section with bytes')

    def section(self, va):
        return next(s['name'] for s in self.secs + self.bss if s['address'] <= va < s['address'] + s['size'])

    def slot(self, va):
        """What the dynamic relocation of a pointer names: an import, or an address."""
        found = self.imports.get(va) or self.im.slots.get(va)
        require(found is not None, f'{va:#x} has no dynamic relocation')
        return found


def fields(node, start, end, rows):
    """Destination of every relocation field, read from the node. Each must be the operand of one instruction."""
    found = {}
    for i in CS.disasm(node.read(start, end - start), start):
        for at, size in ((i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)):
            if at and size == 4:
                found[i.address - start + at] = i
    out = []
    for r in rows:
        i = found.get(r['offset'])
        require(i is not None, f"field {r['offset']} is no operand")
        inner = i.address + i.size - start - r['offset'] + r['addend']  # offset inside a data object
        require(inner == 0 or r['kind'] == 2 and inner > 0, 'the addend is the distance to the next instruction')
        value = struct.unpack('<i', node.read(start + r['offset'], 4))[0]
        call = i.mnemonic in ('call', 'jmp') and i.operands[0].type == capstone.x86.X86_OP_IMM
        require(call == (r['kind'] == 4), 'PLT32 fields are direct calls, the others are memory operands')
        out.append(start + r['offset'] - r['addend'] + value)
    return out


def data_equal(node, va, want):
    """A data object of the build against the node: bytes, and what each pointer in it names."""
    holes = {int(k) + n for k in want['pointers'] for n in range(8)}
    raw = bytes.fromhex(want['bytes'])
    if want['section'] == '.bss':
        require(node.section(va) == '.bss' and not any(raw) and not holes, f'{va:#x} is no .bss object')
        return
    there = node.read(va, len(raw))
    require(all(there[k] == raw[k] for k in range(len(raw)) if k not in holes), f'data at {va:#x}')
    for k, p in want['pointers'].items():
        got = int(node.slot(va + int(k)), 16)
        if 'text' in p:
            require(node.read(got, len(p['text'].encode())).decode().endswith(p['text']), f'text behind {va:#x}+{k}')
        else:
            require(got == p['address'], f'pointer {va:#x}+{k} is {got:#x}')


def bind(node, record, destinations):
    """One node address per symbol and one symbol per address; data by content, slots by what they name."""
    seen = {}
    for r, d in zip(record['relocations'], destinations):
        require(seen.setdefault(r['symbol'], d) == d, f"{r['symbol']} has two addresses")
    # Two instances may be one function of the node only if this build gives both the same code (recorded by extract).
    names = [next((k for k, group in enumerate(record['same_code']) if s in group), s) for s in seen]
    require(len(set(seen.values())) == len(set(names)), 'two symbols share an address')
    require(set(seen) == set(record['referents']), 'referent list')
    for symbol, want in record['referents'].items():
        va = seen[symbol]
        require(want['address'] == va, f'{symbol} is at {va:#x}')
        if 'data' in want:
            data_equal(node, va, want['data'])
        elif 'import' in want:
            require(node.slot(va) == want['import'], f'{symbol} slot')
        elif 'slot_function' in want:
            require(node.slot(va) == want['slot_function'] and int(want['slot_function'], 16) in node.im.fdes, f'{symbol} slot')
        elif 'slot_data' in want:
            require(node.slot(va) == want['slot_data'], f'{symbol} slot')
            data_equal(node, int(want['slot_data'], 16), want['behind'])
        elif 'stub' in want:
            require(node.read(va, 2) == b'\xff\x25' and node.slot(va + 6 + struct.unpack('<i', node.read(va + 2, 4))[0]) == want['stub'], f'{symbol} stub')
        else:
            require(va in node.im.fdes and node.im.fdes[va]['end'] - va == want['node_bytes'], f'{symbol} is no function start')
    return seen


def frame_json(f):
    """The unwind record, with the frame program up to its last instruction. The DW_CFA_nop padding behind it is counted apart."""
    f = dict(f, cfa=f['cfa'][:program_end(f['cfa'])])
    return json.loads(json.dumps({k: f[k] for k in FIELDS}, default=lambda b: b.hex()))


def verify(node, record, body):
    require(h(node.data) == SHA, 'target digest')
    start, end = record['start'], record['end']
    require((start, end) in [f[:2] for f in FUNCTIONS] and node.im.fdes[start]['end'] == end, 'FDE extent')
    target = node.read(start, end - start)
    require(len(body) == len(target) and h(body) == record['source_body_sha256'], 'body')
    require(h(target) == record['target_body_sha256'], 'target body')
    require(all(r['kind'] in KINDS for r in record['relocations']), 'relocation kinds')
    masked = {r['offset'] + k for r in record['relocations'] for k in range(4)}
    require(all(body[i] == 0 for i in masked), 'fields are empty in the object')
    result = compare(body, target, record['relocations'])
    require(result['relocation_qualified'], 'bytes outside the relocation fields')
    numbers = dict(raw_equal=result['raw_equal_bytes'], fixed=len(target) - len(masked), fixed_equal=result['equal_non_relocation_bytes'])
    require(numbers == record['numbers'], f'numbers {numbers}')
    seen = bind(node, record, fields(node, start, end, record['relocations']))
    placed = bytearray(body)
    for r in record['relocations']:
        struct.pack_into('<i', placed, r['offset'], seen[r['symbol']] + r['addend'] - start - r['offset'])
    require(bytes(placed) == target, 'S + A - P')
    require(frame_json(node.im.frame(start)) == record['frame'], 'unwind record')
    return numbers, bytes(placed)


def controls(node, record, body):
    """Every changed input must be refused."""
    count = 0

    def refused(*a):
        nonlocal count
        try:
            verify(node, *a)
        except (ValueError, KeyError, StopIteration, UnicodeDecodeError):
            count += 1
            return
        raise SystemExit('a control was accepted')
    copy = lambda: json.loads(json.dumps(record))  # noqa: E731
    masked = {r['offset'] + k for r in record['relocations'] for k in range(4)}
    target = node.read(record['start'], record['end'] - record['start'])
    for i in range(0, len(body)):
        if i in masked:
            continue
        bad = bytearray(body)
        bad[i] ^= 1
        require(not compare(bytes(bad), target, record['relocations'])['relocation_qualified'], f'changed byte {i}')
        count += 1
    refused(copy(), body[:-1])
    refused(copy(), body + b'\x90')
    for n in range(len(record['relocations'])):
        bad = copy()
        del bad['relocations'][n]
        refused(bad, body)
    for symbol, r in record['referents'].items():
        bad = copy()
        bad['referents'][symbol]['address'] += 1
        refused(bad, body)
        for key, value in (('import', 'memmove'), ('stub', 'memmove'), ('slot_function', '0x1000'), ('slot_data', '0x1000'), ('node_bytes', 1)):
            if key in r:
                bad = copy()
                bad['referents'][symbol][key] = value
                refused(bad, body)
        for key in ('data', 'behind'):
            if key in r and r[key]['section'] != '.bss':
                holes = {int(k) + n for k in r[key]['pointers'] for n in range(8)}
                free = [k for k in range(len(r[key]['bytes']) // 2) if k not in holes]
                if free:
                    bad = copy()
                    raw = bytearray.fromhex(r[key]['bytes'])
                    raw[free[0]] ^= 1
                    bad['referents'][symbol][key]['bytes'] = raw.hex()
                    refused(bad, body)
                for k, p in r[key]['pointers'].items():
                    bad = copy()
                    bad['referents'][symbol][key]['pointers'][k] = {'text': 'x' + p['text'][1:]} if 'text' in p else {'address': p['address'] + 1}
                    refused(bad, body)
    for n in range(len(record['same_code'])):
        bad = copy()
        del bad['same_code'][n]
        refused(bad, body)
    bad = copy()
    bad['frame']['cfa'] = bad['frame']['cfa'][:-2]
    refused(bad, body)
    return count


class Build:
    def __init__(self, folder):
        self.objects = [Object(p.read_bytes()) for p in sorted(Path(folder).glob('**/*.o'))]
        require(bool(self.objects), f'no objects in {folder}')
        self.where, self.functions = {}, {}
        for o in self.objects:
            for name, kind, sec, value, size in o.syms:
                if sec and sec < len(o.sh) and name and kind != 3:
                    self.where.setdefault(o.text(name), (o, sec, value, size))
            for names, sec, at, size in o.functions():
                for n in names:
                    self.functions[n] = (o, sec, at, size)

    def symbol(self, o, index):
        """Name, and the object that defines it."""
        name, kind, sec, value, size = o.syms[index]
        if sec:
            label = o.text(name) if name and kind != 3 else o.section_name(sec) + (f'+{value}' if value else '')
            return label, (o, sec, value, size or o.sh[sec][5])
        label = o.text(name)
        return label, self.where.get(label)

    def data(self, node, place, va):
        """Content of a data object, with what its pointers name. Function pointers are read from the node: a type only."""
        o, sec, value, size = place
        kind = o.section_name(sec)
        if o.sh[sec][1] == 8:
            return dict(section='.bss', bytes='00' * size, pointers={})
        raw, pointers = bytearray(o.section(sec)[value:value + size]), {}
        for at, (k, index, add) in sorted(o.relocations(sec).items()):
            if not value <= at < value + size:
                continue
            require(k == 1, 'absolute pointer')
            raw[at - value:at - value + 8] = bytes(8)
            label, there = self.symbol(o, index)
            got = int(node.slot(va + at - value), 16)
            if there and there[0].sh[there[1]][2] & 4 == 0 and there[0].sh[there[1]][1] == 1 and size == 24:
                q, s, v, _ = there
                length = struct.unpack_from('<Q', o.section(sec), value + 8)[0]
                path = q.section(s)[v + add:][:length].decode()
                want = node.read(got, struct.unpack('<Q', node.read(va + 8, 8))[0]).decode()
                pointers[str(at - value)] = {'text': path}
                require(want == path, f'{path} is {want} in the node')
            else:
                pointers[str(at - value)] = {'address': got, 'symbol': plain(label)}
        return dict(section='.' + kind.split('.')[1] + ('.rel.ro' if '.rel.ro' in kind else ''), bytes=raw.hex(), pointers=pointers)


def built(ref, node, place, va):
    """The callee of the same build against the function that the node calls. Shown, not credited."""
    if not place or va not in node.im.fdes:
        return
    q, sec, value, n = place
    code, spans = q.body(sec, value, n)
    other = node.read(va, node.im.fdes[va]['end'] - va)
    holes = {k for x, w in spans for k in range(x, x + w)}
    ref['built_bytes'] = n
    ref['built_equal_outside_fields'] = n == len(other) and all(code[k] == other[k] for k in range(n) if k not in holes)
    ref['built_frame_equal'] = frame_json(q.frame(sec, value)) == frame_json(node.im.frame(va))


def code_of(b, place):
    """Bytes of a function with the destinations of its fields by name, for the comparison of two instances."""
    o, sec, at, size = place
    return o.section(sec)[at:at + size], tuple((x - at, k, plain(b.symbol(o, i)[0]), a) for x, (k, i, a) in sorted(o.relocations(sec).items()) if at <= x < at + size)


def extract(b, node, start, end, name):
    target = node.read(start, end - start)
    hits = {}
    for k, (o, sec, at, size) in b.functions.items():
        if name in k and size == end - start:
            holes = {x - at + n for x in o.relocations(sec) if at <= x < at + size for n in range(4)}
            body = o.section(sec)[at:at + size]
            if all(body[n] == target[n] for n in range(size) if n not in holes):
                hits[k] = (o, sec, at, size)
    require(len(hits) >= 1, f'{start:#x}: no body like the node')
    symbol, (o, sec, at, size) = min(hits.items())
    body = o.section(sec)[at:at + size]
    rows, places, labels = [], {}, {}
    for x, (kind, index, add) in sorted(o.relocations(sec).items()):
        if not at <= x < at + size:
            continue
        label, place = b.symbol(o, index)
        kind = 9 if kind in (41, 42) else kind
        short = plain(label)
        if kind == 2:
            short = labels.setdefault(label, f'data{len(labels)}')
        rows.append(dict(offset=x - at, width=4, kind=kind, addend=add, symbol=short))
        places[short] = place
    record = dict(symbol=plain(symbol), start=start, end=end, source_body_sha256=h(body), source_offset=0,
                  target_body_sha256=h(target), relocations=rows, referents={})
    for r, d in zip(rows, fields(node, start, end, rows)):
        s, place = r['symbol'], places[r['symbol']]
        if s in record['referents']:
            continue
        ref = record['referents'][s] = dict(address=d)
        if r['kind'] == 2:
            ref['data'] = b.data(node, place, d)
        elif r['kind'] == 9:
            what = node.slot(d)
            if d in node.imports:
                ref['import'] = what
                require(place is None and plain(s) == what, f'{s} is {what}')
            elif int(what, 16) in node.im.fdes:
                ref['slot_function'] = what
                built(ref, node, place, int(what, 16))
            else:
                ref['slot_data'] = what
                ref['behind'] = b.data(node, place, int(what, 16))
        elif d in node.im.fdes:
            ref['node_bytes'] = node.im.fdes[d]['end'] - d
            built(ref, node, place, d)
        else:
            require(place is None and node.read(d, 2) == b'\xff\x25', f'{s} at {d:#x}')
            ref['stub'] = node.slot(d + 6 + struct.unpack('<i', node.read(d + 2, 4))[0])
            require(ref['stub'] == s, f'{s} is {ref["stub"]}')
    record['frame'] = frame_json(o.frame(sec, at))
    record['frame_padding'] = dict(built=len(o.frame(sec, at)['cfa']) - len(record['frame']['cfa']) // 2,
                                   node=len(node.im.frame(start)['cfa']) - len(record['frame']['cfa']) // 2)
    groups = {}
    for s, place in places.items():
        if record['referents'][s].get('node_bytes') and place:
            groups.setdefault((record['referents'][s]['address'], code_of(b, place)), []).append(s)
    record['same_code'] = [g for g in groups.values() if len(g) > 1]
    c = compare(body, target, rows)
    record['numbers'] = dict(raw_equal=c['raw_equal_bytes'], fixed=len(target) - 4 * len(rows), fixed_equal=c['equal_non_relocation_bytes'])
    return record, body


def windows(index, key):
    top = json.loads((ROOT / index).read_text(encoding="utf-8"))
    for part in [top] + [json.loads((ROOT / p).read_text(encoding="utf-8")) for p in top['shards']]:
        yield from (w for w in (part if isinstance(part, list) else part.get(key, [])) if w['target'] == 'node115')


def registry(records):
    """Address of every referent and the registered window or import that it reaches."""
    refs = [(s, r) for record in records for s, r in record['referents'].items()]
    code = {w['start']: w['id'] for w in windows('research/byte-windows.json', 'windows')}
    want = [(int(r['slot_data'], 16), len(r['behind']['bytes']) // 2) if 'slot_data' in r else (r['address'], len(r['data']['bytes']) // 2)
            for _, r in refs if 'data' in r or 'slot_data' in r]
    data = [w for w in windows('research/data-windows.json', 'data_windows') if any(w['address'] <= a and a + n <= w['address'] + w['size'] for a, n in want)]
    out = {}
    for _, r in refs:
        at = r['address']
        if 'import' in r or 'stub' in r:
            out[at] = 'import ' + r.get('import', r.get('stub'))
        elif 'data' in r or 'slot_data' in r:
            a, n = (int(r['slot_data'], 16), len(r['behind']['bytes']) // 2) if 'slot_data' in r else (at, len(r['data']['bytes']) // 2)
            out[at] = next((w['id'] for w in data if w['address'] <= a and a + n <= w['address'] + w['size']), None)
        else:
            out[at] = code.get(int(r['slot_function'], 16) if 'slot_function' in r else at)
    return out


def shown(ref):
    if 'data' in ref or 'behind' in ref:
        d = ref.get('data') or ref['behind']
        text = next((p['text'] for p in d['pointers'].values() if 'text' in p), None)
        if text:
            return '%s:%d:%d' % ((text,) + struct.unpack('<II', bytes.fromhex(d['bytes'])[16:24]))
        return f"{len(d['bytes']) // 2} bytes of {d['section']}, {len(d['pointers'])} pointers"
    what = ref.get('import') or ref.get('stub') or ref.get('slot_function') or f"{ref['node_bytes']} bytes in the node"
    if 'built_bytes' in ref:
        what += f"; built {ref['built_bytes']} bytes, equal outside fields {ref['built_equal_outside_fields']}, frame equal {ref['built_frame_equal']}"
    return what


def load():
    data = (HERE / 'body.bin').read_bytes()
    for r in json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']:
        yield r, data[r['source_offset']:r['source_offset'] + r['end'] - r['start']]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--objects', nargs='+', default=[])
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--registry', action='store_true')
    args = ap.parse_args()
    node = Node()
    for k, folder in enumerate(args.objects):
        b = Build(folder)
        found = [extract(b, node, *f) for f in FUNCTIONS]
        at = 0
        for r, body in found:
            r['source_offset'], at = at, at + len(body)
        data = b''.join(body for _, body in found)
        if args.write and not k:
            (HERE / 'body.bin').write_bytes(data)
            (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, records=[r for r, _ in found]), indent=1) + '\n', encoding="utf-8")
        stored = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']
        require([r for r, _ in found] == stored and data == (HERE / 'body.bin').read_bytes(), f'build {k + 1} differs from the stored records')
        print(f'build {k + 1}: the same bodies and records')
    whole, reach = b'', registry([r for r, _ in load()]) if args.registry else {}
    for record, body in load():
        n, placed = verify(node, record, body)
        whole += placed
        print(f"{record['start']:#x}..{record['end']:#x}: {len(body)} bytes, {n['raw_equal']} raw equal, {n['fixed_equal']} of {n['fixed']} equal outside "
              f"{len(record['relocations'])} relocation fields; all equal after the fields are placed at the node's addresses")
        pad = record['frame_padding']
        print('  FDE range, call frame program, CIE, personality and exception table equal; padding behind the program: '
              f"{pad['built']} bytes in the object, {pad['node']} in the node")
        for symbol, ref in record['referents'].items():
            print(f"  {ref['address']:#x} {symbol[-70:]}: {shown(ref)}" + (f" -> {reach[ref['address']]}" if reach else ''))
        print('  controls refused', controls(node, record, body))
    if args.write:
        (HERE / 'placed.bin').write_bytes(whole)
    require((HERE / 'placed.bin').read_bytes() == whole, 'placed.bin')
    print(f'placed.bin: {len(whole)} bytes, the bodies with S + A - P in their fields')


if __name__ == '__main__':
    main()
