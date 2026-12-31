#!/usr/bin/env python3
"""0x4e11020 of node #115: the byte-sequence reader of Action, against the ordinary rustc object of build.sh.

  compare.py --check             recompute every number from the stored files and the node (default)
  compare.py --objects DIR...    also take the body and everything it refers to from fresh builds and compare with the stored files
  compare.py --objects DIR --write

Both ELF files are read as data. Nothing is executed.
"""
import argparse
from collections import Counter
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

START, END, SHA = 0x4E11020, 0x4E13B2A, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER, CALL_SITE = 0x47EAFA0, 0x47EB03F
NAME = 'next_element_seed'
ARMS = 92
SISTERS = {0x4D8BD80: 0x914C74, 0x4D3F940: 0x9136B8}  # the two other Action readers of this copy, with their switch tables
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
        self.pointers, self.imports = {}, {}
        for at, info, add in struct.iter_unpack('<QQq', self.data[rela['offset']:rela['offset'] + rela['size']]):
            if info & 0xffffffff == 8:  # RELATIVE
                self.pointers[at] = add
            elif info & 0xffffffff == 6 and not add:  # GLOB_DAT
                self.imports[at] = dynamic[info >> 32]
        self.frames = {}

    def end(self, va):
        return self.im.fdes[va]['end']

    def frame(self, va):
        if va not in self.frames:
            self.frames[va] = self.im.frame(va)
        return self.frames[va]

    def read(self, va, size):
        for s in self.secs:
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'{va:#x} is in no section with bytes')

    def section(self, va):
        return next((s['name'] for s in self.secs if s['address'] <= va < s['address'] + s['size']), None)

    def strings(self, va, count):
        """An array of count &str."""
        return [self.read(self.pointers[at], struct.unpack('<Q', self.read(at + 8, 8))[0]) for at in range(va, va + 16 * count, 16)]

    def table(self, va, function):
        return [va + cell - function for cell, in struct.iter_unpack('<i', self.read(va, 4 * ARMS))]


def sites(node):
    """Field position to instruction, for every 4-byte operand of the node's function."""
    found, end = {}, START
    for i in CS.disasm(node.read(START, END - START), START):
        require(i.address == end, 'decoder gap')
        end += i.size
        for at, size in ((i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)):
            if at and size == 4:
                found[i.address - START + at] = i
    require(end == END, 'incomplete disassembly')
    return found


def destinations(node, rows):
    """Destination of every relocation field, read from the node, and no reference without a relocation."""
    found, out, seen = sites(node), [], set()
    for r in rows:
        i = found.get(r['offset'])
        require(i is not None, f"field {r['offset']} is no operand")
        require(i.address + i.size == START + r['offset'] + 4, 'the field ends its instruction')
        call = i.mnemonic in ('call', 'jmp') and i.operands[0].type == capstone.x86.X86_OP_IMM
        rip = any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands)
        require(call == (r['kind'] == 4) and rip != call, 'PLT32 fields are direct calls, the others are memory operands')
        out.append(START + r['offset'] + 4 + struct.unpack('<i', node.read(START + r['offset'], 4))[0])
        seen.add(r['offset'])
    for at, i in found.items():
        branch = i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)
        rip = any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands)
        if at not in seen and (rip or branch):
            goal = i.address + i.size + struct.unpack('<i', node.read(START + at, 4))[0]
            require(START <= goal < END, f'unrecorded reference at {at}')
    return out


def holds(node, ref, va):
    """Whether the node has the compiled content of a referent at va."""
    try:
        if 'text' in ref:
            return node.section(va) == '.rodata' and node.read(va, len(ref['text'])) == ref['text'].encode()
        if 'strings' in ref:
            return node.section(va) == '.data.rel.ro' and node.strings(va, len(ref['strings'])) == [s.encode() for s in ref['strings']]
        if 'location' in ref:
            path, line, column = ref['location']
            return (node.section(va) == '.data.rel.ro' and struct.unpack('<QII', node.read(va + 8, 16)) == (len(path), line, column)
                    and node.read(node.pointers[va], len(path)) == path.encode())
        if 'arms' in ref:
            return node.section(va) == '.rodata' and node.table(va, START) == ref['arms']
        if 'import' in ref:
            return node.section(va) == '.got' and node.imports.get(va) == ref['import']
        if 'got_function' in ref:
            goal = node.pointers.get(va)
            return node.section(va) == '.got' and goal in node.im.fdes and node.end(goal) - goal == ref['node_bytes']
        return va in node.im.fdes and node.end(va) - va == ref['node_bytes']
    except (KeyError, ValueError):
        return False


def body_places(node, code, spans):
    """Every node function equal to a compiled body outside its relocation fields."""
    out, holes = [], sorted(spans)
    for va, f in node.im.fdes.items():
        if f['end'] - va != len(code):
            continue
        other, at = node.read(va, len(code)), 0
        for x, w in holes + [(len(code), 0)]:
            if code[at:x] != other[at:x]:
                break
            at = max(at, x + w)
        else:
            out.append(va)
    return sorted(out)


def predict(node, ref, built=None):
    """All node places with the compiled content of a referent, found without looking at the function's own fields."""
    if built:
        places = body_places(node, *built)
        return places if 'got_function' not in ref else sorted(a for a, v in node.pointers.items() if v in places and node.section(a) == '.got')
    if 'text' in ref:
        ro = node.im.secs['.rodata']
        blob, raw = node.data[ro['offset']:ro['offset'] + ro['size']], ref['text'].encode()
        return [ro['address'] + m.start() for m in re.finditer(b'(?=' + re.escape(raw) + b')', blob)]
    if 'strings' in ref or 'location' in ref:
        return [va for va in node.pointers if holds(node, ref, va)]
    if 'arms' in ref:
        ro = node.im.secs['.rodata']
        return [va for va in range(ro['address'], ro['address'] + ro['size'] - 4 * ARMS, 4)
                if struct.unpack('<i', node.read(va, 4))[0] + va - START == ref['arms'][0] and holds(node, ref, va)]
    if 'import' in ref:
        return [va for va, name in node.imports.items() if name == ref['import']]
    return []


def bind(node, record, found):
    """One node address per compiled symbol and content; one symbol per address, equal constants excepted."""
    seen = {}
    for r, d in zip(record['relocations'], found):
        require(seen.setdefault(r['symbol'], d) == d, f"{r['symbol']} has two addresses")
    require(set(seen) == set(record['referents']), 'referent list')
    owner = {}
    for symbol, d in seen.items():  # The linker keeps one copy of equal constants. Nothing else may share an address.
        other, ref = record['referents'][owner.setdefault(d, symbol)], record['referents'][symbol]
        same = any(k in ref and ref[k] == other.get(k) for k in ('text', 'strings'))
        require(owner[d] == symbol or same, 'two different symbols share an address')
    for symbol, ref in record['referents'].items():
        require(ref['address'] == seen[symbol] and holds(node, ref, seen[symbol]), f"{symbol} is not at {seen[symbol]:#x}")
    return seen


def arm_operands(code, start, table):
    """The addresses that every switch arm uses up to and including its first call: type name, field names, reader."""
    at = {i.address: i for i in CS.disasm(code, start)}
    out = []
    for offset in table:
        pc, used = start + offset, []
        while at[pc].mnemonic != 'call':
            i = at[pc]
            require(i.mnemonic[0] != 'j', 'arm without a call')
            used += [i.address + i.size + o.mem.disp for o in i.operands if o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP]
            pc += i.size
        out.append((*sorted(used), at[pc].operands[0].imm))
    return out


def sisters(node, record):
    """The two registered Action readers of this copy use the same addresses in every arm."""
    table, = [r['arms'] for r in record['referents'].values() if 'arms' in r]
    own = arm_operands(node.read(START, END - START), START, table)
    for start, base in SISTERS.items():
        size = node.end(start) - start
        require(arm_operands(node.read(start, size), start, node.table(base, start)) == own, f'{start:#x} uses another address in an arm')
    return own


def frame_json(f):
    return json.loads(json.dumps({k: f[k] for k in FIELDS}, default=lambda b: b.hex(), sort_keys=True))


def verify(node, record, body):
    require(record['start'] == START and record['end'] == END == node.end(START), 'FDE extent')
    target = node.read(START, END - START)
    require(len(body) == len(target) and h(body) == record['source_body_sha256'], 'body')
    require(h(target) == record['target_body_sha256'], 'target body')
    require(all(r['kind'] in KINDS and r['width'] == 4 for r in record['relocations']), 'relocation kinds')
    masked = {r['offset'] + k for r in record['relocations'] for k in range(4)}
    require(all(body[i] == 0 for i in masked), 'fields are empty in the object')
    result = compare(body, target, record['relocations'])
    require(result['relocation_qualified'], 'bytes outside the relocation fields')
    numbers = dict(raw_equal=result['raw_equal_bytes'], fixed=len(target) - len(masked), fixed_equal=result['equal_non_relocation_bytes'])
    require(numbers == record['numbers'], f'numbers {numbers}')
    seen = bind(node, record, destinations(node, record['relocations']))
    placed = bytearray(body)
    for r in record['relocations']:
        struct.pack_into('<i', placed, r['offset'], seen[r['symbol']] - 4 - START - r['offset'])
    require(bytes(placed) == target, 'S + A - P')
    require(frame_json(node.frame(START)) == record['frame'], 'unwind record')
    return numbers, bytes(placed)


def table_bytes(record, address):
    """The switch table as the linker leaves it: compiled arm offset + function address - table address."""
    ref, = [r for r in record['referents'].values() if 'arms' in r]
    return b''.join(struct.pack('<i', START + arm - address) for arm in ref['arms'])


def controls(node, record, body):
    """Every changed input must be refused."""
    count = 0

    def refused(*a):
        nonlocal count
        try:
            verify(node, *a)
        except (ValueError, KeyError, UnicodeDecodeError):
            count += 1
            return
        raise SystemExit('a control was accepted')
    copy = lambda: json.loads(json.dumps(record, sort_keys=True))  # noqa: E731
    masked = {r['offset'] + k for r in record['relocations'] for k in range(4)}
    target = node.read(START, END - START)
    for i in range(len(body)):
        if i not in masked:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(bytes(bad), target, record['relocations'])['relocation_qualified'], f'changed byte {i}')
            count += 1
    refused(copy(), body[:-1])
    refused(copy(), body + b'\x90')
    found = destinations(node, record['relocations'])
    for n in range(len(record['relocations'])):
        rows = record['relocations'][:n] + record['relocations'][n + 1:]
        require(not compare(body, target, rows)['relocation_qualified'], f'field {n} dropped')
        count += 1
    for symbol, ref in record['referents'].items():
        for key, value in (('address', ref['address'] + 1), ('text', 'wrong'), ('strings', ['wrong']), ('location', ['value.rs', 1, 1]),
                           ('import', 'memmove'), ('node_bytes', 1), ('arms', ref.get('arms', [0])[::-1])):
            if key in ref:
                bad = {**ref, key: value}
                try:
                    bind(node, {**record, 'referents': {**record['referents'], symbol: bad}}, found)
                except (ValueError, KeyError):
                    count += 1
                else:
                    raise SystemExit(f'{symbol}: changed {key} was accepted')
    bad = copy()
    bad['frame']['cfa'] = bad['frame']['cfa'][:-2]
    refused(bad, body)
    bad = copy()
    bad['frame']['cie'] = '00' + bad['frame']['cie'][2:]
    refused(bad, body)
    return count


class Build:
    def __init__(self, folder):
        self.objects = [Object(p.read_bytes()) for p in sorted(Path(folder).glob('*.rcgu.o')) if p.read_bytes()[:4] == b'\x7fELF']
        require(bool(self.objects), f'no objects in {folder}')
        self.where, self.functions = {}, {}
        for o in self.objects:
            for name, kind, sec, value, size in o.syms:
                if sec and sec < len(o.sh) and name and kind != 3:
                    self.where.setdefault(o.text(name), (o, sec, value, size))
            for names, sec, at, size in o.functions():
                for n in names:
                    self.functions[n] = (o, sec, at, size)

    def symbol(self, o, index, shift=0):
        """Name, and the place that defines it."""
        name, kind, sec, value, size = o.syms[index]
        label = o.text(name) if name and kind != 3 else o.section_name(sec)
        if sec:
            return label + (f'+{shift}' if shift else ''), (o, sec, value + shift, (size or o.sh[sec][5]) - shift)
        require(not shift, 'offset from an undefined symbol')
        return label, self.where.get(label)


def read_strings(b, o, sec, at, count):
    out, rel = [], o.relocations(sec)
    for x in range(at, at + 16 * count, 16):
        q, sec2, value, _ = b.symbol(o, rel[x][1], rel[x][2])[1]
        length, = struct.unpack_from('<Q', o.section(sec), x + 8)
        out.append(q.section(sec2)[value:value + length].decode())
    return out


def extract(folder, node):
    b = Build(folder)
    hits = {k: v for k, v in b.functions.items() if NAME in k and v[3] == END - START}
    require(len(hits) == 1, f'{len(hits)} bodies of the node size')
    (symbol, (o, sec, at, size)), = hits.items()
    body = o.section(sec)[at:at + size]
    rows, places, labels = [], {}, {}
    for x, (kind, index, add) in sorted(o.relocations(sec).items()):
        if not at <= x < at + size:
            continue
        label, place = b.symbol(o, index, add + 4)
        if label not in labels:  # Data has no stable name, and instances of one generic function share theirs: number them in order of first use.
            stem = 'data' if kind == 2 else plain(label)
            labels[label] = f'{stem}#{sum(v.split("#")[0] == stem for v in labels.values())}'
        short = labels[label]
        rows.append(dict(offset=x - at, width=4, kind=kind, addend=add, symbol=short))
        places[short] = place
    found = destinations(node, rows)
    record = dict(symbol=plain(symbol), start=START, end=END, source_body_sha256=h(body), source_offset=0,
                  target_body_sha256=h(node.read(START, END - START)), relocations=rows, referents={})
    code = {i.address: i for i in CS.disasm(body, 0)}
    ends = {i.address + i.size: i for i in code.values()}
    for r, d in zip(rows, found):
        s, place = r['symbol'], places[r['symbol']]
        if s in record['referents']:
            continue
        ref, built = dict(address=d), None
        record['referents'][s] = ref
        if r['kind'] == 2:
            p, sec2, value, n = place
            rel = p.relocations(sec2)
            if value in rel and rel[value][0] == 2:  # switch table: 4-byte PC-relative cells
                ref['arms'] = []
                for cell in range(value, value + 4 * ARMS, 4):
                    kind, index, add = rel[cell]
                    require(kind == 2 and p is o and o.syms[index][2] == sec, 'table cell')
                    ref['arms'].append(o.syms[index][3] + add - (cell - value) - at)
            elif value in rel:
                raw = p.section(sec2)
                if n == 24 and NAME in symbol and struct.unpack_from('<I', raw, value + 16)[0] == 1096:
                    length, line, column = struct.unpack_from('<QII', raw, value + 8)
                    q, sec3, value3, _ = b.symbol(p, rel[value][1], rel[value][2])[1]
                    ref['location'] = [q.section(sec3)[value3:value3 + length].decode(), line, column]
                else:
                    # field names: the next instructions load their number into r9d
                    pc, count = r['offset'] + 4, None
                    while count is None:
                        i = code[pc]
                        pc += i.size
                        if i.mnemonic == 'mov' and i.op_str.startswith('r9d, '):
                            count = int(i.op_str.split(', ')[1], 0)
                    require(n == 16 * count, f'{n} bytes for {count} names')
                    ref['strings'] = read_strings(b, p, sec2, value, count)
            else:
                ref['text'] = p.section(sec2)[value:value + n].decode()
        elif place is None or s == 'memcpy#0':
            require(r['kind'] == 9, f'{s} is not defined in the build')
            goal = node.pointers.get(d)
            ref.update({'import': s.split('#')[0]} if goal is None else dict(got_function=goal, node_bytes=node.end(goal) - goal))
        else:
            goal = node.pointers.get(d) if r['kind'] == 9 else d
            if r['kind'] == 9:
                ref['got_function'] = goal
            ref['node_bytes'] = node.end(goal) - goal
            q, sec2, value, n = place
            built = q.body(sec2, value, n)
            code2, spans = built
            other = node.read(goal, node.end(goal) - goal)
            holes = {k for x, w in spans for k in range(x, x + w)}
            ref['built_bytes'] = n
            ref['built_equal_outside_fields'] = n == len(other) and all(code2[k] == other[k] for k in range(n) if k not in holes)
            ref['built_frame_equal'] = not differences(q.frame(sec2, value), node.frame(goal))
        equal = predict(node, ref, built)
        ref['equal_places'], ref['here'] = len(equal), d in equal
    record['frame'] = frame_json(o.frame(sec, at))
    target = node.read(START, END - START)
    c = compare(body, target, rows)
    record['numbers'] = dict(raw_equal=c['raw_equal_bytes'], fixed=len(target) - 4 * len(rows), fixed_equal=c['equal_non_relocation_bytes'])
    return record, body


def encode(record):
    """One line per relocation and referent."""
    rest = {k: v for k, v in record.items() if k not in ('relocations', 'referents')}
    rows = ',\n '.join(json.dumps(r, sort_keys=True) for r in record['relocations'])
    refs = ',\n '.join(f'{json.dumps(k, sort_keys=True)}: {json.dumps(v, sort_keys=True)}' for k, v in record['referents'].items())
    return ('{"target_sha256": "%s", "records": [{%s,\n"relocations": [\n %s],\n"referents": {\n %s}}]}\n'
            % (SHA, json.dumps(rest, sort_keys=True)[1:-1], rows, refs))


def basis(ref):
    """How well the build alone fixes the destination, before the node's displacement is read."""
    if ref['here']:
        return 'predicted' if ref['equal_places'] == 1 else 'one of several equal places'
    require('built_bytes' in ref or 'got_function' in ref, 'data is not at its address')
    return 'read from the node only'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--objects', nargs='+', default=[])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    node = Node()
    require(h(node.data) == SHA, 'target digest')
    for k, folder in enumerate(args.objects):
        record, body = extract(folder, node)
        if args.write and not k:
            _, placed = verify(node, record, body)
            (HERE / 'body.bin').write_bytes(body)
            (HERE / 'placed.bin').write_bytes(placed)
            (HERE / 'records.json').write_text(encode(record))
            table, = [r['address'] for r in record['referents'].values() if 'arms' in r]
            (HERE / 'table.bin').write_bytes(table_bytes(record, table))
        same = body == (HERE / 'body.bin').read_bytes() and encode(record) == (HERE / 'records.json').read_text()
        require(same, f'build {k + 1} differs from the stored record')
        print(f'build {k + 1}: the same body and record')
    record, body = json.loads((HERE / 'records.json').read_text())['records'][0], (HERE / 'body.bin').read_bytes()
    n, placed = verify(node, record, body)
    require(placed == (HERE / 'placed.bin').read_bytes(), 'placed.bin')
    print(f"{START:#x}..{END:#x}: {len(body)} bytes, {n['raw_equal']} raw equal, {n['fixed_equal']} of {n['fixed']} equal outside "
          f"{len(record['relocations'])} relocation fields; all {len(body)} equal after S + A - P")
    print('FDE range, call frame program, CIE and exception table (none on both sides) equal' if record['frame']['lsda'] is None
          else 'FDE range, call frame program, CIE and exception table equal')
    refs = record['referents']
    table, = [r['address'] for r in refs.values() if 'arms' in r]
    require((HERE / 'table.bin').read_bytes() == table_bytes(record, table) == node.read(table, 4 * ARMS), 'switch table')
    print(f'switch table {table:#x}: {ARMS} cells, {4 * ARMS} bytes equal')
    arms = sisters(node, record)
    print(f"{len(arms)} arms use the {len(set(sum(arms, ())))} addresses (type name, field names, reader) that the same arms of {' and '.join(hex(a) for a in SISTERS)} use")
    for ref in refs.values():  # The places of the data are searched again; those of a callee need the build.
        if 'node_bytes' not in ref:
            places = predict(node, ref)
            require((ref['equal_places'], ref['here']) == (len(places), ref['address'] in places), f"places of {ref['address']:#x}")
    kinds = Counter(basis(r) for r in refs.values())
    fields = Counter(basis(refs[r['symbol']]) for r in record['relocations'])
    print('referents', dict(kinds))
    print('fields', dict(fields))
    print('fields by type', {KINDS[k]: v for k, v in Counter(r['kind'] for r in record['relocations']).items()})
    for symbol, ref in refs.items():
        what = (repr(ref['text']) if 'text' in ref else ref.get('strings') or ref.get('location') or ref.get('import')
                or ('switch table' if 'arms' in ref else f"{ref['node_bytes']} bytes in the node"))
        if 'built_bytes' in ref:
            what = f"{what}; built {ref['built_bytes']}, equal outside fields {ref['built_equal_outside_fields']}, frame equal {ref['built_frame_equal']}"
        print(f"  {ref['address']:#x} {symbol[-60:]}: {what}; {basis(ref)} ({ref['equal_places']})")
    print('controls refused', controls(node, record, body))


if __name__ == '__main__':
    main()
