#!/usr/bin/env python3
"""0x46d4190 and 0x46d84e0 of node #115 against one ordinary rustc build of the RE-010 serializer harness with model.patch.

  compare.py --check             recompute every number of records.json from body.bin and the node
  compare.py --objects DIR...    also extract the body, its callees and its data from fresh builds and compare them with records.json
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
from unwind_compare_115 import FIELDS, Object, differences, load_target, require  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FUNCTIONS = [(0x46D4190, 0x46D4BFB, '19trailing_stop_order'), (0x46D84E0, 0x46D896D, '25sub_account_spot_transfer')]
EARLIER = ROOT / 'research/work-items/RE-005-i3912-trailing-json/pre.bin'  # rustc's own body of the earlier source
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL'}
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def h(b):
    return sha256(b).hexdigest()


def plain(name):
    """A symbol without rustc's crate hash and LLVM's suffix, which change with the build folder."""
    name = re.sub(r'\.llvm\.\d+$', '', name)
    return re.sub(r'17h[0-9a-f]{16}E$', 'E', name)


class Node:
    def __init__(self):
        self.im = load_target()
        self.data = self.im.data
        self.secs = [s for s in self.im.secs.values() if s['address'] and s['type'] != 8]
        dynamic = [name for name, _, _ in self.im._symtab('.dynsym', '.dynstr')]
        rela = self.im.secs['.rela.dyn']
        self.imports = {at: dynamic[info >> 32] for at, info, add in struct.iter_unpack(
            '<QQq', self.data[rela['offset']:rela['offset'] + rela['size']]) if info & 0xffffffff == 6 and not add}  # GLOB_DAT

    def read(self, va, size):
        for s in self.secs:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'{va:#x} is in no section with bytes')

    def section(self, va):
        return next(s['name'] for s in self.secs if s['address'] <= va < s['address'] + s['size'])

    def slot(self, va):
        """What the dynamic relocation of a GOT slot names: an import, or a function address."""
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
        require(i.address + i.size == start + r['offset'] + 4, 'the field ends its instruction')
        value = struct.unpack('<i', node.read(start + r['offset'], 4))[0]
        call = i.mnemonic in ('call', 'jmp') and i.operands[0].type == capstone.x86.X86_OP_IMM
        require(call == (r['kind'] == 4), 'PLT32 fields are direct calls, the others are memory operands')
        out.append(start + r['offset'] + 4 + value)
    return out


def location(node, va):
    path, length, line, column = struct.unpack('<QQII', node.read(va, 24))
    path = node_pointer(node, va)
    return [node.read(path, length).decode(), line, column]


def node_pointer(node, va):
    """Relocated pointer at va: the image is position independent, so the value is the RELATIVE addend."""
    return int(node.im.slots[va], 16) if node.im.slots[va].startswith('0x') else None


def bind(node, record, destinations):
    """One node address per symbol and one symbol per address; literals, Locations and slots by content."""
    seen = {}
    for r, d in zip(record['relocations'], destinations):
        require(seen.setdefault(r['symbol'], d) == d, f"{r['symbol']} has two addresses")
    require(len(set(seen.values())) == len(seen), 'two symbols share an address')
    require(set(seen) == set(record['referents']), 'referent list')
    for symbol, want in record['referents'].items():
        va = seen[symbol]
        require(want['address'] == va, f'{symbol} is at {va:#x}')
        if 'text' in want:
            raw = want['text'].encode()
            require(node.section(va) == '.rodata' and node.read(va, len(raw)) == raw, f'{symbol} literal')
        elif 'location' in want:
            path, line, column = location(node, va)
            require(node.section(va) == '.data.rel.ro' and [line, column] == want['location'][1:]
                    and path.endswith(want['location'][0]), f'{symbol} is {path}:{line}:{column}')
        elif 'import' in want:
            require(node.slot(va) == want['import'], f'{symbol} slot')
        elif 'slot_function' in want:
            require(node.slot(va) == want['slot_function'] and int(want['slot_function'], 16) in node.im.fdes, f'{symbol} slot')
        else:
            require(va in node.im.fdes and node.im.fdes[va]['end'] - va == want['node_bytes'], f'{symbol} is no function start')
    return seen


def frame_json(f):
    return json.loads(json.dumps({k: f[k] for k in FIELDS}, default=lambda b: b.hex()))


def verify(node, record, body):
    require(h(node.data) == SHA, 'target digest')
    start, end = record['start'], record['end']
    require((start, end) in [f[:2] for f in FUNCTIONS] and node.im.fdes[start]['end'] == end, 'FDE extent')
    target = node.read(start, end - start)
    require(len(body) == len(target) and h(body) == record['source_body_sha256'], 'body')
    require(h(target) == record['target_body_sha256'], 'target body')
    require(all(r['kind'] in KINDS and r['addend'] == -4 for r in record['relocations']), 'relocation kinds')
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
    record['placed'] = bytes(placed)
    require(frame_json(node.im.frame(start)) == record['frame'], 'unwind record')
    return numbers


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
        bad = bytearray(body)
        bad[i] ^= 1
        if i in masked:
            continue
        require(not compare(bytes(bad), target, record['relocations'])['relocation_qualified'], f'changed byte {i}')
        count += 1
    refused(copy(), body[:-1])
    refused(copy(), body + b'\x90')
    for n in range(len(record['relocations'])):
        bad = copy()
        del bad['relocations'][n]
        refused(bad, body)
    for symbol in record['referents']:
        bad = copy()
        bad['referents'][symbol]['address'] += 1
        refused(bad, body)
        for key, value in (('text', 'wrong'), ('location', ['ser.rs', 1, 1]), ('import', 'memmove'), ('slot_function', '0x1000'), ('node_bytes', 1)):
            if key in record['referents'][symbol]:
                bad = copy()
                bad['referents'][symbol][key] = value
                refused(bad, body)
    bad = copy()
    bad['frame']['cfa'] = bad['frame']['cfa'][:-2]
    refused(bad, body)
    return count


class Build:
    def __init__(self, folder):
        self.objects = [Object(p.read_bytes()) for p in sorted(Path(folder, 'objects').glob('shared-*.rcgu.o'))]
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


def extract(b, node, start, end, name):
    hits = {k: v for k, v in b.functions.items() if name in k and 'Serialize' in k and v[3] == end - start}
    require(len(hits) == 1, f'{len(hits)} bodies of the node size')
    (symbol, (o, sec, at, size)), = hits.items()
    body = o.section(sec)[at:at + size]
    rows, places, labels = [], {}, {}
    for x, (kind, index, add) in sorted(o.relocations(sec).items()):
        if not at <= x < at + size:
            continue
        label, place = b.symbol(o, index)
        short = plain(label)
        if kind == 2:  # Data has no stable name: number it in order of first use.
            short = labels.setdefault(label, f'data{len(labels)}')
        rows.append(dict(offset=x - at, width=4, kind=kind, addend=add, symbol=short))
        places[short] = place
    record = dict(symbol=plain(symbol), start=start, end=end, source_body_sha256=h(body), source_offset=0,
                  target_body_sha256=h(node.read(start, end - start)), relocations=rows, referents={})
    for r, d in zip(rows, fields(node, start, end, rows)):
        s, place = r['symbol'], places[r['symbol']]
        if s in record['referents']:
            continue
        ref = record['referents'][s] = dict(address=d)
        if r['kind'] == 2:
            p, sec2, value, n = place
            raw = p.section(sec2)[value:value + n]
            pointer = p.relocations(sec2).get(value)
            if pointer:
                require(n == 24 and raw[:8] == bytes(8), 'Location')
                length, line, column = struct.unpack('<QII', raw[8:])
                (q, sec3, value3, _) = b.symbol(p, pointer[1])[1]
                path = q.section(sec3)[value3 + pointer[2]:][:length].decode()
                ref['location'] = ['/'.join(path.split('/')[-2:]) if path.endswith('.rs') else path, line, column]
            else:
                ref['text'] = raw.decode()
        elif r['kind'] == 9 and s in ('memcpy',):
            ref['import'] = s
        elif r['kind'] == 9:
            ref['slot_function'] = node.slot(d)
        else:
            ref['node_bytes'] = node.im.fdes[d]['end'] - d
        # The callee of the same build against the function the node calls. Shown, not credited.
        va = int(ref['slot_function'], 16) if 'slot_function' in ref else d
        if r['kind'] != 2 and s != 'memcpy' and place:
            q, sec2, value, n = place
            code, spans = q.body(sec2, value, n)
            other = node.read(va, node.im.fdes[va]['end'] - va)
            holes = {k for x, w in spans for k in range(x, x + w)}
            ref['built_bytes'] = n
            ref['built_equal_outside_fields'] = n == len(other) and all(code[k] == other[k] for k in range(n) if k not in holes)
            ref['built_frame_equal'] = not differences(q.frame(sec2, value), node.im.frame(va))
    record['frame'] = frame_json({**o.frame(sec, at)})
    record['numbers'] = {}
    target = node.read(start, end - start)
    c = compare(body, target, rows)
    record['numbers'] = dict(raw_equal=c['raw_equal_bytes'], fixed=len(target) - 4 * len(rows), fixed_equal=c['equal_non_relocation_bytes'])
    return record, body


def negative(node):
    """The earlier source of 0x46d4190 as rustc alone leaves it, and the body that main had registered before."""
    start, end, _ = FUNCTIONS[0]
    early = EARLIER.read_bytes()
    require(len(early) == 2687 and len(early) != end - start, 'the earlier body has another size')
    old = (ROOT / 'research/work-items/RE-005-node115-m-action-wire-a/body.bin').read_bytes()
    target = node.read(start, end - start)
    same = sum(a == b for a, b in zip(old, target))
    require(len(old) == end - start and same == 1534, 'the replaced candidate')
    return len(early), same


def registry(record):
    """(address, what it reaches) of every referent, from the byte and data window registries."""
    def windows(index, key):
        top = json.loads((ROOT / index).read_text(encoding="utf-8"))
        for part in [top] + [json.loads((ROOT / p).read_text(encoding="utf-8")) for p in top['shards']]:
            yield from (w for w in (part if isinstance(part, list) else part.get(key, [])) if w['target'] == 'node115')
    want = {int(r.get('slot_function', '0'), 16) or r['address'] for r in record['referents'].values()}
    code = {w['start']: w for w in windows('research/byte-windows.json', 'windows') if w['start'] in want}
    data = [w for w in windows('research/data-windows.json', 'data_windows') if any(w['address'] <= a < w['address'] + w['size'] for a in want)]
    out = []
    for symbol, r in record['referents'].items():
        at = r['address']
        if 'import' in r:
            out.append((at, 'import ' + r['import']))
        elif 'text' in r or 'location' in r:
            size = len(r['text'].encode()) if 'text' in r else 24
            out.append((at, next((w['id'] for w in data if w['address'] <= at and at + size <= w['address'] + w['size']), None)))
        else:
            va = int(r['slot_function'], 16) if 'slot_function' in r else at
            out.append((at, code[va]['id'] if va in code else None))
    return out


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
        built = [extract(b, node, *f) for f in FUNCTIONS]
        at = 0
        for r, body in built:
            r['source_offset'], at = at, at + len(body)
        data = b''.join(body for _, body in built)
        if args.write and not k:
            (HERE / 'body.bin').write_bytes(data)
            (HERE / 'records.json').write_text(json.dumps(dict(target_sha256=SHA, records=[r for r, _ in built]), indent=1) + '\n', encoding="utf-8")
        stored = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']
        require([r for r, _ in built] == stored and data == (HERE / 'body.bin').read_bytes(), f'build {k + 1} differs from the stored records')
        print(f'build {k + 1}: the same bodies and records')
    whole = b''
    for record, body in load():
        n = verify(node, record, body)
        whole += record.pop('placed')
        print(f"{record['start']:#x}..{record['end']:#x}: {len(body)} bytes, {n['raw_equal']} raw equal, {n['fixed_equal']} of {n['fixed']} equal outside "
              f"{len(record['relocations'])} relocation fields; all equal after the fields are placed at the node's addresses")
        print('  FDE range, call frame program, CIE, personality and exception table equal')
        reach = dict(registry(record)) if args.registry else {}
        for symbol, ref in record['referents'].items():
            what = ref.get('text') or ref.get('location') or ref.get('import') or ref.get('slot_function') or f"{ref['node_bytes']} bytes in the node"
            if 'built_bytes' in ref:
                what = f"{what}; built {ref['built_bytes']} bytes, equal outside fields {ref['built_equal_outside_fields']}, frame equal {ref['built_frame_equal']}"
            print(f"  {ref['address']:#x} {symbol[-70:]}: {what}" + (f" -> {reach[ref['address']]}" if reach else ''))
        print('  controls refused', controls(node, record, body))
    if args.write:
        (HERE / 'placed.bin').write_bytes(whole)
    require((HERE / 'placed.bin').read_bytes() == whole, 'placed.bin')
    print(f'placed.bin: {len(whole)} bytes, the bodies with S + A - P in their fields')
    print('negative controls: %d bytes from the earlier source with rustc alone, %d equal bytes in the replaced candidate' % negative(node))


def load():
    data = (HERE / 'body.bin').read_bytes()
    for r in json.loads((HERE / 'records.json').read_text(encoding="utf-8"))['records']:
        yield r, data[r['source_offset']:r['source_offset'] + r['end'] - r['start']]


if __name__ == '__main__':
    main()
