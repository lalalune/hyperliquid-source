#!/usr/bin/env python3
"""Which kinds of evidence the first-party l1-shared code windows of node #115 have, and which are missing.

Everything is counted from the node and the registries; no packet's own claim is used. For each window: is its code equal
outside the registered fields; does every operand that leaves the function have a registered field; is every function it calls
registered; is every data object it reads in a data window; are its FDE, its search-table entry and its exception table.

  coverage.py          write coverage.json
  coverage.py --check  recompute. A gap that coverage.json does not name, in a function it names, is an error. Windows and
                       data windows registered later only close gaps, so they do not break the check.
"""
import bisect
import collections
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-data-objects'))
import scan  # noqa: E402  (adds tools/)
import byte_progress  # noqa: E402

DATA = ('.rodata', '.data.rel.ro', '.data', '.bss')


def uleb(raw, at):
    value = shift = 0
    while True:
        byte = raw[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


class Node:
    def __init__(self):
        self.node = scan.Node()
        self.rel = self.node.relocations()
        self.spans = {n: (self.node.by[n]['address'], self.node.by[n]['address'] + self.node.by[n]['size'])
                      for n in DATA + ('.text', '.got', '.plt') if n in self.node.by}
        raw, hdr, self.eh = self.node.data, self.node.by['.eh_frame_hdr'], self.node.by['.eh_frame']
        self.fde = {}
        for i in range(struct.unpack_from('<I', raw, hdr['offset'] + 8)[0]):
            start, record = struct.unpack_from('<ii', raw, hdr['offset'] + 12 + 8 * i)
            self.fde[hdr['address'] + start] = (hdr['address'] + record, hdr['address'] + 12 + 8 * i)

    def section(self, address):
        return next((n for n, (a, b) in self.spans.items() if a <= address < b), None)

    def through_got(self, address):
        """Target of a .got slot, or the address itself; None for an imported function."""
        if self.section(address) != '.got':
            return address
        row = self.rel.get(address)
        return row[2] if row and not row[1] else None

    def lsda(self, start):
        raw, va = self.node.data, self.fde[start][0]
        at = self.eh['offset'] + va - self.eh['address']
        cie = at + 4 - struct.unpack_from('<I', raw, at + 4)[0]
        augmentation = raw[cie + 9:raw.index(0, cie + 9)]
        size, field = uleb(raw, at + 16)
        if b'L' not in augmentation or size < 4:
            return None
        delta = struct.unpack_from('<i', raw, field)[0]
        return va + field - at + delta if delta else None

    def record_end(self, start):
        va = self.fde[start][0]
        return va + 4 + struct.unpack_from('<I', self.node.data, self.eh['offset'] + va - self.eh['address'])[0]


class Cover:
    def __init__(self, rows):
        self.rows = sorted(rows)
        self.starts = [r[0] for r in self.rows]

    def __call__(self, a, b):
        while a < b:
            i = bisect.bisect_right(self.starts, a) - 1
            if i < 0 or self.rows[i][1] <= a:
                return False
            a = self.rows[i][1]
        return True


def operands(decoder, code, start):
    """(offset of the 4-byte field, address) of each operand that leaves the function, and the number of decoded bytes."""
    out, size, end = [], 0, start + len(code)
    for i in decoder.disasm(code, start):
        size += i.size
        if (i.group(x86.X86_GRP_CALL) or i.group(x86.X86_GRP_JUMP)) and i.operands[0].type == x86.X86_OP_IMM:
            if not start <= i.operands[0].imm < end:
                out.append((i.address - start + i.imm_offset, i.operands[0].imm))
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                out.append((i.address - start + i.disp_offset, i.address + i.size + op.mem.disp))
    return out, size


def measure():
    node = Node()
    rows = [w for w in byte_progress.load_registry(scan.ROOT)['windows'] if w['target'] == 'node115']
    known = {w['start'] for w in rows}
    wanted = sorted((w for w in rows if w['component'] == 'l1-shared' and not w.get('dependency')), key=lambda w: w['start'])
    covered = Cover((w['address'], w['address'] + w['size'])
                    for w in byte_progress.load_registry(scan.ROOT, 'research/data-windows.json')['data_windows'])
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    n, files = collections.Counter(), {}
    gaps = {k: {} for k in ('code', 'field', 'call', 'data', 'fde', 'eh_frame_hdr', 'exception_table')}
    seen = collections.defaultdict(set)
    for w in wanted:
        start, size, name = w['start'], w['end'] - w['start'], hex(w['start'])
        code = node.node.read(start, size)
        source, ref, fields = w['source'], w.get('relocations'), []
        body = (scan.ROOT / source['path']).read_bytes()
        body = bytes.fromhex(body.decode()) if source['encoding'] == 'hex' else body
        body = body[source.get('offset', 0):][:size]
        if ref:
            if ref['path'] not in files:
                files[ref['path']] = json.loads((scan.ROOT / ref['path']).read_text())
            fields = files[ref['path']]
            for key in ref['pointer']:
                fields = fields[key]
            fields = [fields] if isinstance(fields, dict) else fields
        n['functions'] += 1
        n['bytes'] += size
        equal = (w.get('comparison_mode', 'offset-aligned') == 'offset-aligned' and len(body) == size
                 and byte_progress.compare(body, code, fields)['relocation_qualified'])
        n['functions equal outside fields'] += equal
        n['bytes equal outside fields'] += size * equal
        if not equal:
            gaps['code'][name] = w.get('comparison_mode', 'differs')
        leaving, decoded = operands(decoder, code, start)
        if decoded != size:
            raise SystemExit(f'{name}: decoding stops')
        masked = {r['offset'] for r in fields}
        # an operand without a field was compiled as the node has it, so its bytes were compared
        different = {i for i in range(size) if len(body) == size and body[i] != code[i]}
        for at, target in leaving:
            n['operands that leave'] += 1
            n['operands with a field'] += at in masked
            if at not in masked and different & set(range(at, at + 4)):
                gaps['field'].setdefault(name, []).append(at)
            target = node.through_got(target)
            section = target and node.section(target)
            if section == '.text':
                seen['call'].add(target)
                if target not in known:
                    gaps['call'].setdefault(hex(target), []).append(name)
            elif section in DATA:
                seen[section].add(target)
                if not covered(target, target + 1):
                    gaps['data'].setdefault(hex(target), []).append(name)
        record, entry = node.fde[start]
        table = node.lsda(start)
        for kind, a, b in (('fde', record, node.record_end(start)), ('eh_frame_hdr', entry, entry + 8),
                           ('exception_table', table, table and table + 1)):
            if a is None:
                continue
            n[kind] += 1
            if covered(a, b):
                n[kind + ' covered'] += 1
            else:
                gaps[kind][name] = hex(a)
    n['called functions'], n['called functions registered'] = len(seen['call']), len(seen['call'] & known)
    for section in DATA:
        n[f'{section} objects read'] = len(seen[section])
        n[f'{section} objects covered'] = sum(covered(a, a + 1) for a in seen[section])
    for rows in ('call', 'data'):
        gaps[rows] = {k: sorted(set(v)) for k, v in sorted(gaps[rows].items())}
    return {'target_sha256': byte_progress.digest(node.node.data), 'counts': dict(sorted(n.items())),
            'functions': [hex(w['start']) for w in wanted], 'gaps': gaps}


def new_gaps(now, then):
    """Gaps of `now` that `then` does not name, in functions that `then` names."""
    out, names = [], set(then['functions'])
    for kind, rows in now['gaps'].items():
        for key, value in rows.items():
            if kind in ('call', 'data'):
                late = [f for f in value if f in names and f not in then['gaps'][kind].get(key, ())]
            else:
                late = [key] if key in names and key not in then['gaps'][kind] else []
            out += [(kind, key, f) for f in late]
    return out


def main():
    path, now = HERE / 'coverage.json', measure()
    if '--check' in sys.argv:
        then = json.loads(path.read_text())
        late = new_gaps(now, then)
        lost = sorted(set(then['functions']) - set(now['functions']))
        if late or lost or now['target_sha256'] != then['target_sha256']:
            raise SystemExit(f'new gaps {late[:9]}, windows no longer here {lost[:9]}')
        # controls: a recorded gap that is taken out of the record must be reported
        for kind, rows in now['gaps'].items():
            for key in list(rows)[:1]:
                changed = json.loads(json.dumps(then, sort_keys=True))
                changed['gaps'][kind].pop(key, None)
                if not any(g[0] == kind for g in new_gaps(now, changed)):
                    raise SystemExit(f'control failed: {kind}')
        print('coverage check passed;', len(now['functions']), 'functions')
    else:
        path.write_text(json.dumps(now, separators=(',', ':'), sort_keys=True) + '\n')
    for key, value in now['counts'].items():
        print(f'{key:36}{value:>10,}')
    print('gaps', {k: len(v) for k, v in now['gaps'].items()})


if __name__ == '__main__':
    main()
