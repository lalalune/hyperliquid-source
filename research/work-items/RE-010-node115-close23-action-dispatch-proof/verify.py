"""RE-010 #3924. Predict four complete wrapper field sets from disjoint code."""
import csv
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

import capstone as cs
from capstone import x86
from elftools.elf.elffile import ELFFile

BASE = Path(__file__).resolve().parent.parent
WAVE = BASE / 'RE-010-node115-timed-recording-wrappers-wave4'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROUTERS = {'timed': (0x54a3a00, 0x55f99b0), 'recording': (0x54a2f90, 0x55faa80)}
ARMS = (62, 91)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    # Project the object metadata. Drop all target operands and comparison results.
    raw = (WAVE / 'records.json').read_bytes()
    require(digest(raw) == '7a654357823a1e2fed7a0a157988d0fb8000db62e552d6a81b3dd249efd0abe2', 'records')
    doc = json.loads(raw)
    blob = bytes.fromhex((WAVE / 'rebuilt.hex').read_text())
    require(digest(blob) == doc['rebuilt_sha256'] and doc['target_sha256'] == SHA, 'object archive')
    print(doc['rustc'], ' '.join(doc['flags']), digest(blob))
    result = {}
    for row in doc['records']:
        pos = row['source_offset']
        body = blob[pos:pos + row['source_length']]
        require(digest(body) == row['source_body_sha256'], 'source')
        fields = []
        for r in row['relocations']:
            off = r['offset']
            require(r['width'] == 4 and r['addend'] == -4 and r['kind'] in (2, 4, 9)
                    and body[off:off+4] == bytes(4), 'unexpected RELA')
            # Only these two local functions span separate rustc build groups.
            key = re.sub(r'^(\.text\._ZN4main6check[12])17h[0-9a-f]{16}E$', r'\1', r['symbol'])
            fields.append((off, r['kind'], key))
        result[row['copy'], row['index']] = row['start'], body, fields
    return result


class Node:
    def __init__(self, stream):
        self.data = stream.read()
        require(digest(self.data) == SHA, 'ELF digest')
        print('node115', SHA)
        self.elf = ELFFile(stream)
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        hdr = self.sections['.eh_frame_hdr']
        h = hdr['sh_addr']
        require(hdr.data()[:4] == bytes.fromhex('011b033b'), 'EH encodings')
        count = struct.unpack_from('<I', hdr.data(), 8)[0]
        self.fde = {h+a: h+f for a, f in struct.iter_unpack('<ii', hdr.data()[12:12+8*count])}
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.rela = {a: (i, v) for a, i, v in struct.iter_unpack('<QQq', self.sections['.rela.dyn'].data())}

    def read(self, section, va, n):
        s = self.sections[section]
        offset = va - s['sh_addr']
        require(0 <= offset <= s['sh_size'] - n, section)
        start = s['sh_offset'] + offset
        return self.data[start:start+n]

    def size(self, va):
        f = self.fde[va]
        length, cie, pc, size = struct.unpack('<IIiI', self.read('.eh_frame', f, 16))
        require(length >= 12 and f+8+pc == va and size > 0, 'FDE')
        require(self.read('.eh_frame', f+4-cie+4, 4) == bytes(4), 'CIE')
        return size

    def route(self, va):
        body = self.read('.text', va, self.size(va))
        code = {i.address: i for i in self.md.disasm(body, va)}
        tables = []
        for i in code.values():
            if i.mnemonic != 'lea' or i.operands[1].mem.base != x86.X86_REG_RIP:
                continue
            t = i.address + i.size + i.disp
            if not 0x430400 <= t < 0xb9ea40:
                continue
            entries = [t+x for x in struct.unpack('<92i', self.read('.rodata', t, 368))]
            if all(x in code for x in entries):
                nxt = i.address+i.size
                for op in ('movsxd', 'add', 'jmp'):
                    require(code[nxt].mnemonic == op, 'table dispatch')
                    nxt += code[nxt].size
                tables.append((t, entries))
        require(len(tables) == 1, 'unique router table')
        t, entries = tables[0]
        calls = {}
        for arm in ARMS:
            pc = entries[arm]
            for _ in range(30):
                i = code[pc]
                if i.mnemonic == 'call':
                    require(i.bytes[0] == 0xe8, 'direct arm')
                    dst = i.operands[0].imm
                    print(f'{va:#x} table={t:#x}[{arm}] landing={entries[arm]:#x} call={pc:#x} -> {dst:#x}/{self.size(dst)}')
                    calls[arm] = dst
                    break
                if i.mnemonic == 'jmp' and i.operands[0].type == x86.X86_OP_IMM:
                    pc = i.operands[0].imm
                else:
                    require(not i.group(cs.CS_GRP_JUMP) and i.mnemonic != 'ret', 'ambiguous arm')
                    pc += i.size
            require(arm in calls, 'missing call')
        return calls

    def helper(self, kind, dst, name):
        if kind == 9:
            info, add = self.rela[dst]
            if name == 'memcmp':
                require(info & 0xffffffff == 6 and
                        self.sections['.dynsym'].get_symbol(info >> 32).name == name, 'memcmp GOT')
                return 'GLOB_DAT:memcmp'
            require(info == 8, 'GOT RELATIVE')
            return f'RELATIVE:{add:#x}/{self.size(add)}'
        if kind == 2:
            info, path = self.rela[dst]
            n, line, col = struct.unpack('<QII', self.read('.data.rel.ro', dst+8, 16))
            require(info == 8 and self.read('.rodata', path, n).endswith(b'/indexmap/src/map.rs'), 'location')
            return f'indexmap/src/map.rs:{line}:{col}'
        if name == '_Unwind_Resume':
            inst = next(self.md.disasm(self.read('.plt', dst, 6), dst))
            require(inst.mnemonic == 'jmp' and inst.operands[0].mem.base == x86.X86_REG_RIP, 'PLT')
            slot = dst + inst.size + inst.disp
            rel, = [r for r in self.sections['.rela.plt'].iter_relocations() if r['r_offset'] == slot]
            require(self.sections['.dynsym'].get_symbol(rel['r_info_sym']).name == name, 'resume')
            return 'PLT:resume'
        return f'FDE:{self.size(dst)}'


def compare(body, actual, plan):
    require(len(body) == len(actual), 'extent')
    cursor = 0
    for off, expected in sorted(plan.items()):
        require(cursor <= off and body[cursor:off] == actual[cursor:off], 'non-field')
        require(actual[off:off+4] == expected, f'field +{off}')
        cursor = off+4
    require(body[cursor:] == actual[cursor:], 'non-field')


def witness(node, record, wanted):
    va, body, fields = record
    actual = node.read('.text', va, node.size(va))
    compare(body, actual, {o: actual[o:o+4] for o, _, _ in fields})
    found = {}
    for off, kind, symbol in fields:
        key = kind, symbol
        if key in wanted:
            dst = va+off+4+struct.unpack_from('<i', actual, off)[0]
            require(found.setdefault(key, dst) == dst, 'inconsistent witness')
    require(found.keys() == wanted, 'missing witness symbol')
    print(f'peer {va:#x} size={len(body)} keys={len(found)}')
    return found


def predict(node, records):
    ranges = [(va, va+len(body)) for va, body, _ in records.values()]
    ranges += [(va, va+node.size(va)) for va in (0x4e0fd10, 0x4e10080, *ROUTERS['timed'], *ROUTERS['recording'])]
    ranges.sort()
    require(all(end <= start for (_, end), (start, _) in zip(ranges, ranges[1:])), 'overlapping inputs')
    choose = node.route(0x4e0fd10)
    require(choose == node.route(0x4e10080) and len(set(choose.values())) == 2, 'selector split')
    plans = {}
    for copy, (outer, inner) in ROUTERS.items():
        wrapper, deposit = node.route(outer), node.route(inner)
        require(len(set(deposit.values())) == 1, 'shared handler')
        for arm in ARMS:
            va, body, fields = records[copy, arm]
            require(va == wrapper[arm] and node.size(va) == len(body) == 2228, 'outer binding')
            local = {}
            for off, kind, name in fields:
                if name.startswith('.text._ZN4main6choose'):
                    local[kind, name] = choose[arm]
                if name.startswith('.text._ZN4main7deposit'):
                    local[kind, name] = deposit[arm]
            require(len(local) == 2 and len(fields) == 17, 'local dependencies')
            wanted = {(k, s) for _, k, s in fields} - local.keys()
            if arm == 62:
                peers = [witness(node, records[copy, j], wanted) for j in (34, 53, 54)]
                require(peers[0] == peers[1] == peers[2], 'peer disagreement')
                for (kind, name), dst in peers[0].items():
                    print(kind, name, hex(dst), node.helper(kind, dst, name))
            require(wanted == peers[0].keys(), 'symbol set')
            targets = peers[0] | local
            plan = {}
            for off, kind, name in fields:
                dst = targets[kind, name]
                # Compare individual S+A-P (or GOT slot / PLT entry) values only.
                plan[off] = struct.pack('<i', dst-4-(va+off))
            plans[copy, arm] = plan
    return plans, choose


def check(node):
    records = inputs()
    plans, choose = predict(node, records)
    total = raw = count = 0
    for key, plan in plans.items():
        va, body, fields = records[key]
        actual = node.read('.text', va, len(body))
        compare(body, actual, plan)
        diffs = sum(a != b for a, b in zip(body, actual))
        print(f'{va:#x} raw_diff={diffs} predicted_diff=0 offset:type:expected=observed',
              ' '.join(f'{o}:{k}:{plan[o].hex()}' for o, k, _ in fields))
        for offset in [*plan, 0]:
            bad = bytearray(actual)
            bad[offset] ^= 1
            try:
                compare(body, bad, plan)
            except ValueError as exc:
                require(str(exc) == (f'field +{offset}' if offset else 'non-field'), 'wrong failure')
            else:
                raise ValueError('corruption accepted')
        other = choose[sum(ARMS)-key[1]]
        slot, = [o for o, _, name in fields if name.startswith('.text._ZN4main6choose')]
        wrong = plan | {slot: struct.pack('<i', other-4-(va+slot))}
        try:
            compare(body, actual, wrong)
        except ValueError as exc:
            require(str(exc) == f'field +{slot}', 'unexpected selector failure')
        else:
            raise ValueError('swapped selector accepted')
        total += len(body)
        raw += diffs
        count += len(plan)
    print(f'bytes={total} raw_diff={raw} fields={count} field_bytes={4*count} residual=0')
    print(f'rejected single-bit corruptions: {count} displacement, {len(plans)} opcode. Rejected {len(plans)} selector swaps')


def reconcile(node):
    # Optional moving catalogue check, separate from the invariant prediction log.
    windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
    by_extent = {(w['start'], w['end']): w for w in windows}
    starts = {w['start'] for w in windows}
    for packet, filename in [('scope', 'scope.tsv'), ('mapped-inventory', 'inventory.tsv')]:
        with (BASE / ('RE-010-node115-action-dispatch-' + packet) / filename).open() as stream:
            rows = list(csv.DictReader(stream, delimiter='\t'))
        counts = Counter()
        for row in rows:
            if packet == 'scope':
                group, va, end = row['role'], int(row['start'], 16), int(row['end'], 16)
            else:
                group = 'three-router' if row['in_three_router'] == '1' else 'other'
                va, end = int(row['start_va'], 16), int(row['end_va'], 16)
            require(node.size(va) == end-va, f'extent {va:#x}')
            w = by_extent.get((va, end))
            status = ('different-end' if va in starts else 'absent') if not w else (
                'dispatch' if w['component'] == 'action-dispatch' else 'other-component')
            counts[group, status, 'rows'] += 1
            counts[group, status, 'bytes'] += end-va
        for group, status, unit in sorted(counts):
            if unit == 'rows':
                print(packet, group, status, counts[group, status, unit], counts[group, status, 'bytes'])


if __name__ == '__main__':
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        if sys.argv[1:] == ['--scope']:
            reconcile(Node(stream))
        else:
            require(len(sys.argv) == 1, 'use --scope or no options')
            check(Node(stream))
