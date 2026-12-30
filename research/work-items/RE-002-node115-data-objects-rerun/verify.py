#!/usr/bin/env python3
"""Check every record of this packet against node #115. No build is needed; the node is only read.

For each object: the compiled bytes in data.bin equal the node's bytes; the pointer slots are exactly the
R_X86_64_RELATIVE entries of .rela.dyn in that range, with the recorded addends; and the recorded reference
(an instruction's RIP-relative operand, that operand through .got, or a pointer slot) leads into the object.
Each cell of a jump table leads to an instruction boundary of the function that reads the table.
"""
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
import scan  # noqa: E402

SECTIONS = {'.rodata', '.data.rel.ro', '.data'}


def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, text):
    if not ok:
        raise SystemExit(f'FAIL: {text}')


def check(doc, blob, node, rel=None, decode=True):
    """Return counts, or raise SystemExit with the first violation."""
    rel = rel or node.relocations()
    slots, ends = sorted(rel), dict(node.functions())
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(doc['target_sha256'] == scan.SHA256, 'target digest')
    require(hashlib.sha256(blob).hexdigest() == doc['data_sha256'], 'data.bin digest')
    at = last = 0
    counts = dict(objects=0, bytes=0, slots=0, operands=0, got=0, pointers=0, tables=0, cells=0)
    for r in doc['records']:
        va, size = r['address'], r['size']
        name = f"{va:#x}+{size}"
        require(va >= last, f'{name} overlaps the record before it')
        last = va + size
        require(r['offset'] == at, f'{name} source offset')
        body, at = blob[at:at + size], at + size
        require(len(body) == size and hashlib.sha256(body).hexdigest() == r['sha256'], f'{name} compiled digest')
        require(r['section'] in SECTIONS and node.section(va) == r['section'] == node.section(va + size - 1), f'{name} section')
        require(node.read(va, size) == body, f'{name} bytes differ')
        want = {va + x['offset']: x['addend'] for x in r['relocations']}
        have = slots[bisect.bisect_left(slots, va):bisect.bisect_left(slots, va + size)]
        require(sorted(want) == have, f'{name} pointer slots')
        require(all(rel[s] == (8, '', want[s]) for s in have), f'{name} addends')
        require(8 * len(have) < size, f'{name} has pointer slots only')
        how = r['reached_by']
        if 'instruction' in how:
            insn, fn = how['instruction'], how['function']
            require(fn <= insn < ends.get(fn, 0), f'{name} instruction outside its FDE')
            _, length, _, ops = next(md.disasm_lite(node.read_text(insn, 15), insn))
            m = scan.RIP.search(ops)
            require(m is not None, f'{name} no RIP operand')
            disp = int(m[3], 0) if m[3] else 0
            target = insn + length + (-disp if m[2] == '-' else disp)
            if 'got' in how:
                require(target == how['got'] and rel[target][0] == 8, f'{name} got slot')
                target = rel[target][2]
                counts['got'] += 1
            else:
                counts['operands'] += 1
        else:
            target = rel[how['slot']][2]
            counts['pointers'] += 1
        require(va <= target < va + size, f'{name} reference leads elsewhere')
        if r.get('cells') and decode and 'instruction' in how:
            fn = how['function']
            marks, starts = set(), set()
            for a, length, _, ops in md.disasm_lite(node.read_text(fn, ends[fn] - fn), fn):
                marks.add(a)
                m = scan.RIP.search(ops) if '[rip' in ops else None
                if m:
                    disp = int(m[3], 0) if m[3] else 0
                    starts.add(a + length + (-disp if m[2] == '-' else disp))
            require(size == 4 * r['cells'], f'{name} holds more than its tables')
            cells = struct.unpack(f'<{size // 4}i', body)
            table = va       # a section of the C compiler can hold several tables of one function
            for i, cell in enumerate(cells):
                table = va + 4 * i if va + 4 * i in starts else table
                require(table + cell in marks, f'{name} cell {i} off a boundary')
            counts['tables'] += 1
            counts['cells'] += len(cells)
        counts['objects'] += 1
        counts['bytes'] += size
        counts['slots'] += len(have)
    require(at == len(blob), 'data.bin has bytes without a record')
    return counts


class Node(scan.Node):
    def read_text(self, va, size):
        s = self.by['.text']
        off = s['offset'] + va - s['address']
        return self.data[off:off + size]


def controls(doc, blob, node, rel):
    """Changed inputs must be refused. Returns the number of refused changes."""
    import copy
    first = next(i for i, r in enumerate(doc['records']) if r['relocations'])
    r = doc['records'][first]
    flipped = bytearray(blob)
    flipped[r['offset'] + r['relocations'][0]['offset'] + 8] ^= 1
    changes = [('byte', None, bytes(flipped))]
    for label, edit in (
            ('address', lambda d: d['records'][first].update(address=r['address'] + 8)),
            ('size', lambda d: d['records'][first].update(size=r['size'] - 1)),
            ('addend', lambda d: d['records'][first]['relocations'][0].update(addend=0)),
            ('missing slot', lambda d: d['records'][first]['relocations'].pop()),
            ('reference', lambda d: d['records'][first].update(reached_by={'slot': r['address'] + r['relocations'][0]['offset']})),
            ('section', lambda d: d['records'][first].update(section='.text'))):
        changed = copy.deepcopy(doc)
        edit(changed)
        changes.append((label, changed, blob))
    refused = 0
    for label, changed, data in changes:
        changed = changed or {**doc, 'data_sha256': hashlib.sha256(data).hexdigest(), 'records': [
            {**x, 'sha256': hashlib.sha256(data[x['offset']:x['offset'] + x['size']]).hexdigest()} for x in doc['records']]}
        try:
            check(changed, data, node, rel, decode=False)
        except SystemExit:
            refused += 1
        else:
            raise SystemExit(f'FAIL: control "{label}" was accepted')
    return refused


def main():
    node = Node()
    doc, blob = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_218_2334), (HERE / 'data.bin').read_bytes()
    rel = node.relocations()
    counts = check(doc, blob, node, rel)
    results = json.loads((HERE / 'results.json').read_text())
    require((results['records'], results['bytes'], results['pointer_slots']) == (counts['objects'], counts['bytes'], counts['slots']), 'results.json')
    print('OK', json.dumps(counts))
    print('controls refused', controls(doc, blob, node, rel), 'of 7')


if __name__ == '__main__':
    main()
