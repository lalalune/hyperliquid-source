# SPDX-License-Identifier: MIT
"""Offline RE-010 #3924. Recover first-call xrefs and check exact catalogue extents."""
import csv
import hashlib
import io
import re
import struct
import subprocess
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

BASE = '979e2fa219541d989738686f494d3d5c00d0d557'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRIES = Path('research/work-items/RE-010-node115-action-entry-inventory/entries.tsv')
ROUTERS = {
    'central': (0x2bda7c0, 0x2bdbaa0, 0x2c76380),
    'timed': (0x54a3a00, 0x55f99b0, 0x560d850),
    'recording': (0x54a2f90, 0x55faa80, 0x560d4f0),
}
AUX = {0x23992e0, 0x58c1900, 0x58c1ac0, 0x2bdb920, 0x4d90ba0, 0x4d90d40}
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    check(digest(data) == expected, f'source drift {path}')
    return data


class Node:
    def __init__(self, stream):
        check(hashlib.file_digest(stream, 'sha256').hexdigest() == SHA, 'node #115 digest')
        stream.seek(0)
        self.elf = ELFFile(stream)
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.dynamic = {}
        for name in ('.rela.dyn', '.rela.plt'):
            for address, info, addend in struct.iter_unpack('<QQq', self.sections[name].data()):
                if info == 8:  # R_X86_64_RELATIVE
                    self.dynamic[address] = addend
                elif info & 0xffffffff in (6, 7):  # GLOB_DAT or JUMP_SLOT
                    self.dynamic[address] = self.sections['.dynsym'].get_symbol(info >> 32).name
        with open('work/index/node-115-fde.tsv') as f:
            self.fdes = {int(r[0], 16): (int(r[1], 16), int(r[4], 16))
                         for r in csv.reader(f, delimiter='\t') if r[3] == '.text'}

    def read(self, section, va, n):
        sec = self.sections[section]
        delta = va - sec['sh_addr']
        check(0 <= delta <= sec['sh_size'] - n, f'{section} {va:#x}')
        self.elf.stream.seek(sec['sh_offset'] + delta)
        return self.elf.stream.read(n)

    def body(self, va):
        end, fde = self.fdes[va]
        n, cie, start, size = struct.unpack('<IIiI', self.read('.eh_frame', fde, 16))
        check(n >= 12 and cie and start + fde + 8 == va and size == end - va, f'FDE {va:#x}')
        return self.read('.text', va, size)

    def decode(self, va):
        body = self.body(va)
        ins = {p: (n, m, op) for p, n, m, op in MD.disasm_lite(body, va)}
        check(sum(x[0] for x in ins.values()) == len(body), f'decode {va:#x}')
        return ins

    def switch(self, va):
        code = self.decode(va)
        # lea rax,[rip+disp32] / movsxd rcx,[rax+rcx*4] / add rcx,rax / jmp rcx
        p, = [q for q, (_, m, op) in code.items() if (m, op) == ('jmp', 'rcx')]
        raw = self.read('.text', p - 14, 16)
        check(raw[:3] == b'\x48\x8d\x05' and raw[7:] == bytes.fromhex('48630c884801c1ffe1'),
              'signed switch consumer')
        base = p - 7 + struct.unpack_from('<i', raw, 3)[0]
        land = [base + d for d in struct.unpack('<92i', self.read('.rodata', base, 368))]
        check(len(set(land)) == 92 and set(land) <= code.keys(), 'switch destinations')
        return code, base, land

    def calls(self, code, entry, first_only):
        """Follow both conditional successors. No exception edges or path feasibility."""
        todo, seen, calls = [entry], set(), {}
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            n, m, op = code[pc]
            if m == 'call':
                if op.startswith('0x'):
                    calls[pc] = int(op, 16)
                elif 'rip' in op:
                    slot = pc + n + struct.unpack('<i', self.read('.text', pc + n - 4, 4))[0]
                    calls[pc] = self.dynamic.get(slot)
                if first_only or pc + n not in code:
                    continue
            if m.startswith('j'):
                todo.append(int(op, 16))
            if m not in ('ret', 'jmp', 'ud2', 'int3'):
                todo.append(pc + n)
        return calls


def registered(node, selected):
    """Use only the fixed revision's aligned code rows. The raw counts are quoted, not re-derived."""
    rx = re.compile(rb'\| `(0x[\da-f]+)\.\.(0x[\da-f]+)` \| .* \| ([\d,]+)/([\d,]+) \(')
    matches = {}
    active = False
    with subprocess.Popen(['git', 'show', BASE + ':docs/PROGRESS.md'], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if line.startswith(b'## '):
                active = line.strip() == b'## Registered code windows'
            if active and (m := rx.search(line)) and (start := int(m[1], 16)) in selected:
                end = int(m[2], 16)
                if end == node.fdes[start][0]:
                    check(int(m[4].replace(b',', b'')) == end - start, 'catalogue extent')
                    matches[start] = int(m[3].replace(b',', b''))
    check(proc.returncode == 0, 'git show')
    return matches


def trace(node):
    entries = pinned(ENTRIES, '0a8c885cca084b9fd910b9eb379b9efdcfdbbdcde6c77a36f3692f18b22f3a5b')
    rows = list(csv.DictReader(io.StringIO(entries.decode()), delimiter='\t'))
    check(len(rows) == 276, 'inventory count')
    roles = {'router': set(), 'wrapper': set(), 'handler': set(), 'selector': AUX}
    output = []
    for copy, (outer, inner, core) in ROUTERS.items():
        own = [r for r in rows if r['copy'] == copy]
        check([int(r['index']) for r in own] == list(range(92)), 'entry indices')
        for router, role in ((outer, 'wrapper'), (inner, 'handler')):
            roles['router'].add(router)
            code, base, land = node.switch(router)
            for i, row in enumerate(own):
                if role == 'handler' and i == 0:
                    check(row['handler_va'] == '-' and code[land[i]] ==
                          (5, 'mov', 'byte ptr [rsp + 0x70], 0xe') and
                          code[land[i] + 5][1] == 'jmp', 'inner noop')
                    continue
                dest = int(row[role + '_va'], 16)
                check(len(node.body(dest)) == int(row[role + '_bytes']), 'entry extent')
                roles[role].add(dest)
                sites = node.calls(code, land[i], True)
                pc, = [p for p, d in sites.items() if d == dest]
                output.append((copy, role, i, row['variant'], hex(land[i]), hex(pc), dest))
                if i == 19:
                    # Counterexample: an in-range displacement to slot 18 still decodes,
                    # but must not give the slot 19 entry.
                    wrong = node.calls(code, land[18], True)
                    check(dest not in wrong.values(), 'slot swap went undetected')
                    onward = node.calls(node.decode(dest), dest, False)
                    call, = [p for p, d in onward.items() if d == core]
                    print(f'{copy} {role} router={router:#x} table={base:#x} slot19={land[i]:#x} '
                          f'{pc:#x}->{dest:#x} {call:#x}->{core:#x}')
    check(len(output) == 549, 'binding count')
    print('rejected 6 in-range slot 18 substitutions for slot 19')
    selected = set.union(*roles.values())
    matches = registered(node, selected)
    for role, starts in roles.items():
        lengths = {s: len(node.body(s)) for s in starts}
        hit = starts & matches.keys()
        print(f'{role} exact intervals={len(hit)}/{len(starts)} '
              f'bytes={sum(lengths[s] for s in hit)}/{sum(lengths.values())} '
              f'catalogue_raw_equal_bytes={sum(matches[s] for s in hit)}')
    for s in sorted(AUX):
        print(f'selector {s:#x} raw={matches.get(s, "-")}/{len(node.body(s))}')
    check(roles['wrapper'] <= matches.keys(), 'wrapper coverage at pinned revision')
    text = io.StringIO()
    writer = csv.writer(text, delimiter='\t', lineterminator='\n')
    writer.writerow(('copy', 'role', 'index', 'inferred_name', 'landing_va', 'call_va',
                     'entry_va', 'fde_bytes', 'catalogue_raw_equal_bytes'))
    for *prefix, s in output:
        writer.writerow((*prefix, hex(s), len(node.body(s)), matches.get(s, '-')))
    return text.getvalue()
