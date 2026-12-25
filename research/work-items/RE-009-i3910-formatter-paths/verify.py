#!/usr/bin/env python3
"""Static producer-to-writer checks for eight node #115 Storage Formatter tails."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
import struct
import sys

import capstone as cs

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--save', type=Path, help='export a separate copy instead of comparing')
parser.add_argument('--scalar', action='store_true', help='use standard-library displacement scan')
opts = parser.parse_args()
W = opts.root / 'research/work-items'
FP = W / 'RE-009-i3910-indirect-fp'
sys.path[:0] = [str(opts.root / 'tools'), str(FP)]
from flow import Binary, Flow, end, require, sha, via_rip, u
import bindings
import census

if opts.scalar:
    census.np = None

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# (Expected table, literal, expected text, forwarding thunk, format adapter, reference count)
VISITORS = {
    0x27731f0: (0x6438098, 0x6412ec, 'struct variant FileSnapshotRequest::L4Snapshots', 0x5c57950, 0x5c54e00, 5),
    0x2d4a4d0: (0x644fd18, 0x7c394c, 'struct EvmArchiveBlock', 0x2d49fb0, 0x18be120, 3),
    0x38dba40: (0x646bdd0, 0x7a030f, 'struct DbAccountInfo', 0x452a050, 0x3046740, 15),
    0x5b093f0: (0x64bb5c8, 0x7c394c, 'struct EvmArchiveBlock', 0x57a6f70, 0x4892290, 12),
}
KINDS = {0x3d5ca00: (0x7bd860, 0x7bd948), 0x57e9350: (0x9366a8, 0x936790)}
SHARDS = {0x44e5d80: (0x7d36b8, 0x7d36d0), 0x5aa7780: (0x93c660, 0x93c678)}
ROOTS = set(VISITORS) | set(KINDS) | set(SHARDS)
# One additional level above the immediate producer parents, including GOT aliases.
OUTER = {0x1fb58f0, 0x1968f20, 0x3463170, 0x3262b90, 0x4c293f0, 0x4524660,
         0x57c6530, 0x38c2690, 0x5b57a00, 0x51cf360, 0x3d48330}
GOT = {0x64e8c28: 0x3463170, 0x64e2f88: 0x4c293f0,
       0x64e9528: 0x38c2690, 0x64e7428: 0x51cf360}
TEMPLATES = {0x44f07a: (b'invalid type: ', b', expected ', b''),
             0x431b95: (b'dhs/', b''), 0x44dbf5: (b'db_home contains db_bundle in path: ', b''),
             0x447421: (b'aborting due to panic at ', b':\n', b'\n'),
             0x44c08b: (b'panicked at ', b':\n', b'\nthread panicked while processing panic. aborting.\n')}
WRITERS = {0x63f3d50: (24, 0x141e8f0), 0x64c30f8: (24, 0x5ca92d0),
           0x64c2ec0: (16, 0x5ca5c70)}


def label(x):
    return hex(x) if type(x) == int else x


def fmt_op(i):
    op = (i.mnemonic + ' ' + i.op_str).strip()
    if via_rip(i) is not None:
        op = re.sub(r'(?:qword ptr )?\[rip[^\]]*\]', '@' + hex(via_rip(i)), op)
    return op


def rsp(offset):
    return '[rsp]' if not offset else f'[rsp + {hex(offset) if offset >= 10 else offset}]'


class Check:
    def __init__(self, b, changes=None):
        self.b = b
        self.starts = sorted(b.image.fdes)
        self.fdes, self.ins, self.relocations, self.progs = {}, {}, {}, {}
        self.changes = changes or {}

    def code(self, a):
        items = self.b.decode(a)
        if a not in self.fdes:
            e = end(items[-1])
            info = self.b.image.fdes[a]
            self.fdes[a] = [hex(info['fde']), hex(e), e - a, sha(self.b.image.body(a, e - a))]
        return items

    def body(self, pc):
        return self.starts[bisect_right(self.starts, pc) - 1]

    @lru_cache(None)
    def flow(self, a):
        self.code(a)
        return Flow(self.b, a)

    def seq(self, pc, pattern):
        code = self.code(self.body(pc))
        index = next(j for j, i in enumerate(code) if i.address == pc)
        for j, want in enumerate(pattern.split('|'), index):
            i = code[j]
            op = self.changes.get(('op', i.address), fmt_op(i))
            require(op == want.strip(), f'{i.address:#x} got {op}, expected {want.strip()}')
            self.ins[i.address] = (i.bytes.hex(), op)
        return end(i)

    def origins(self, pc, reg, expected):
        f = self.flow(self.body(pc))
        origins, _, exc = f.definitions(pc, reg)
        require(pc in f.live and origins == [expected] and not exc, f'definitions {pc:#x} {reg}')

    def reloc(self, slot, dest, kind=8):
        got = self.changes.get(('slot', slot), self.b.rela[slot])
        require(got == (kind, dest), f'relocation at {slot:#x}')
        self.relocations[slot] = [kind, label(dest)]

    def table(self, addr, size, align, offsets):
        dims = self.b.read('.data.rel.ro', addr, max(offsets) + 8)
        require(struct.unpack_from('<QQ', dims, 8) == (size, align), 'table size and alignment')
        require(all(addr + n not in self.b.rela for n in (8, 16)), 'literal table dimensions')
        if size == 0:
            require(dims[:8] == bytes(8) and addr not in self.b.rela, 'Expected ZST drop')
        for offset, method in offsets.items():
            self.reloc(addr + offset, method)
            self.code(method)

    def program(self, addr):
        literals = TEMPLATES[addr]
        expected = b'\xc0'.join((bytes([len(v)]) + v) if v else b'' for v in literals) + b'\0'
        data = self.changes.get(('program', addr), self.b.read('.rodata', addr, len(expected)))
        require(data == expected, f'program {addr:#x}')
        count, j = 0, 0
        while data[j]:
            tag = data[j]
            j += 1
            if tag == 0xc0:
                count += 1
            else:
                require(tag < 0x80, 'short literal')
                j += tag
        require(count == len(literals) - 1 and j == len(data) - 1, 'ordered default arguments')
        self.progs[hex(addr)] = dict(raw=data.hex(), literal_parts=[v.decode() for v in literals],
                                     argument_offsets=[16*k for k in range(count)])

    def forward(self, thunk):
        limit = self.seq(thunk, 'mov rax, qword ptr [rdi]|mov rcx, qword ptr [rdi + 8]|'
                         'mov rcx, qword ptr [rcx + 0x18]|mov rdi, rax|jmp rcx')
        require(limit == end(self.code(thunk)[-1]), 'whole forwarding thunk')

    def tail(self, a):
        ins = self.code(a)
        i = ins[-1]
        prior = bindings.trait_call(self.flow(a), i)
        require(prior['mechanism'] == 'formatter_write_str' and prior['targets'] == [],
                'prior receiver remains open at entry')
        result = dict(start=hex(a), pc=hex(i.address), global_binding='open')
        if a in VISITORS:
            table, text, expected, thunk, _, _ = VISITORS[a]
            self.table(table, 0, 1, {24: a})
            self.forward(thunk)
            require(self.b.read('.rodata', text, len(expected)) == expected.encode(), 'visitor literal')
            limit = self.seq(a, 'mov rdi, qword ptr [rsi]|mov rax, qword ptr [rsi + 8]|'
                             f'mov rax, qword ptr [rax + 0x18]|lea rsi, @{text:#x}|'
                             f'mov edx, {len(expected):#x}|jmp rax')
            result.update(text=expected, expected_table=hex(table), adapter=hex(thunk))
        else:
            lengths, offsets = (KINDS | SHARDS)[a]
            limit = self.seq(a, f'movzx eax, byte ptr [rdi]|lea rcx, @{lengths:#x}|'
                             f'mov rdx, qword ptr [rcx + rax*8]|lea rcx, @{offsets:#x}|'
                             'movsxd rax, dword ptr [rcx + rax*4]|add rax, rcx|'
                             'mov rdi, qword ptr [rsi]|mov rcx, qword ptr [rsi + 8]|'
                             'mov rcx, qword ptr [rcx + 0x18]|mov rsi, rax|jmp rcx')
            labels = []
            for k in range(29 if a in KINDS else 3):
                n = struct.unpack('<Q', self.b.read('.rodata', lengths + k*8, 8))[0]
                delta = struct.unpack('<i', self.b.read('.rodata', offsets + k*4, 4))[0]
                labels.append(self.b.read('.rodata', offsets + delta, n).decode())
            require((labels[21:24] == ['EvmTxs', 'EvmBlockNumbers', 'EvmBlocks'] and
                     labels[26:] == ['EvmStateAccounts', 'EvmStateContracts', 'EvmStateStorage'])
                    if a in KINDS else labels == ['Exchange', 'Rpc', 'EvmState'], 'enum labels')
            result.update(labels=labels)
        require(limit == end(i), 'whole formatter')
        return result

    def common(self):
        # Normal allocation and core formatting of an even, aligned arg array.
        for a in TEMPLATES:
            self.program(a)
        self.reloc(0x64df6e8, 0x141e3a0)
        self.reloc(0x64df6f0, 0x1680500)
        self.seq(0x141e49d, 'mov qword ptr [rbp - 0x40], r12|mov qword ptr [rbp - 0x38], rax|'
                 'mov qword ptr [rbp - 0x30], 0|lea rsi, @0x63f3d50|lea rdi, [rbp - 0x40]|'
                 'mov rdx, r15|mov rcx, r14|call @0x64df6f0')
        self.origins(0x141e4be, 'rdx', (0, 'rsi'))
        self.origins(0x141e4be, 'rcx', (0, 'rdx'))
        self.origins(0x141e4be, 'rsi', (0x141e4ad, 'rsi'))
        self.seq(0x1680511, 'mov rbx, rcx|mov r13, rdx|mov r14, rdi|test bl, 1|jne 0x168068b|'
                 'movzx eax, byte ptr [r13]|test al, al|je 0x16806ab|mov qword ptr [rbp - 0x50], rsi|'
                 'mov rcx, qword ptr [rsi + 0x18]|mov qword ptr [rbp - 0x58], rcx|'
                 'mov qword ptr [rbp - 0x30], 0|jmp 0x1680560')
        self.seq(0x1680550, 'movzx eax, byte ptr [r12]|mov r13, r12|test al, al|je 0x16806ab|'
                 'lea r12, [r13 + 1]|movzx r15d, al|test al, al|js 0x1680590|mov rdi, r14|'
                 'mov rsi, r12|mov rdx, r15|call qword ptr [rbp - 0x58]|test al, al|jne 0x16806af|'
                 'add r12, r15|jmp 0x1680550')
        self.seq(0x1680590, 'cmp al, 0x80|je 0x16805b5|cmp r15d, 0xc0|jne 0x16805dc|'
                 'mov r15, qword ptr [rbp - 0x30]|mov rax, r15|shl rax, 4|'
                 'mov qword ptr [rbp - 0x38], 0x60000020|jmp 0x1680652')
        self.seq(0x1680652, 'mov qword ptr [rbp - 0x48], r14|mov rcx, qword ptr [rbp - 0x50]|'
                 'mov qword ptr [rbp - 0x40], rcx|mov rdi, qword ptr [rbx + rax]|'
                 'lea rsi, [rbp - 0x48]|call qword ptr [rbx + rax + 8]|test al, al|'
                 'jne 0x16806af|inc r15|mov qword ptr [rbp - 0x30], r15|jmp 0x1680550')
        self.origins(0x1680530, 'rsi', (0, 'rsi'))
        self.origins(0x1680652, 'r14', (0, 'rdi'))
        self.origins(0x1680666, 'rbx', (0, 'rcx'))
        for a, (size, method) in WRITERS.items():
            self.table(a, size, 8, {24: method})
        for a in (0x141e8f0, 0x5ca92d0):
            self.seq(a+11, 'mov rbx, rdx|mov r14, rdi|mov rax, qword ptr [rdi]|'
                     'mov r15, qword ptr [rdi + 0x10]|sub rax, r15|cmp rdx, rax|'
                     f'ja {a+0x47:#x}|test rbx, rbx|je {a+0x35:#x}|mov rdi, qword ptr [r14 + 8]|'
                     'add rdi, r15|mov rdx, rbx|call @0x64df508|add r15, rbx|'
                     'mov qword ptr [r14 + 0x10], r15|xor eax, eax')
        self.reloc(0x64df508, 'memcpy', 6)
        self.seq(0x5ca5c90, 'mov r13, @0x64dffc0')
        self.seq(0x5ca5ca5, 'mov edi, 2|mov rsi, r15|mov rdx, r14|call r13')
        self.origins(0x5ca5cb0, 'r13', (0x5ca5c90, 'r13'))
        self.reloc(0x64dffc0, 'write', 6)

    def visitor(self, a, uses):
        table, _, _, thunk, adapter, count = VISITORS[a]
        require(len(uses) == count, 'visitor uses')
        results = []
        if a == 0x27731f0:
            self.reloc(0x64e0900, 0x5c54bd0)
            self.reloc(0x64ec4f0, 0x5c55110)
            self.code(0x5c55110)
            self.seq(0x5c54bd0, 'sub rsp, 0x48|mov qword ptr [rsp], rsi|mov qword ptr [rsp + 8], rdx')
            self.seq(0x5c54bdd, 'mov rax, qword ptr [rdi + 0x10]|mov qword ptr [rsp + 0x40], rax|'
                     'movups xmm0, xmmword ptr [rdi]|movaps xmmword ptr [rsp + 0x30], xmm0|'
                     'lea rax, [rsp + 0x30]|mov qword ptr [rsp + 0x10], rax|'
                     'mov rax, @0x64ec4f0|mov qword ptr [rsp + 0x18], rax|mov rax, rsp|'
                     'mov qword ptr [rsp + 0x20], rax|lea rax, @0x5c57950|mov qword ptr [rsp + 0x28], rax|'
                     'lea rdi, @0x44f07a|lea rsi, [rsp + 0x10]|call 0x5c54e00')
            self.seq(adapter+9, 'mov rbx, rsi|mov r14, rdi|test bl, 1|jne 0x5c54e27|'
                     'lea rdi, [rsp + 8]|mov rsi, r14|mov rdx, rbx|call @0x64df6e8')
        else:
            self.reloc(0x64dfed0, 0x5c4f380)
            self.code(0x5c4f380)
            self.seq(adapter+11, f'mov r14, rdx|mov rbx, rdi|test r14b, 1|jne {adapter+0x25:#x}|'
                     'mov rdi, rsp|mov rdx, r14|call @0x64df6e8')
            self.origins(adapter+0x1d, 'rsi', (0, 'rsi'))
        for start, pc, op in uses:
            require(op == 'lea', 'visitor reference form')
            f = self.flow(start)
            if a == 0x27731f0:
                top, data = {0x1fba100: (16, 14), 0x270b640: (16, 15),
                             0x27151c0: (8, 7), 0x2722750: (16, 15)}[start]
                self.seq(pc, f'lea rdx, @{table:#x}|lea rdi, {rsp(top)}|lea rsi, {rsp(data)}|call @0x64e0900')
                self.origins(pc+17, 'rdx', (pc, 'rdx'))
                first = 16
            else:
                k = f.ix[pc]
                first = f.code[k+11].operands[1].mem.disp
                require(first in (0x18, 0x30), 'aligned argument array')
                other = 0x38 if first == 0x18 else 0x18
                self.seq(f.code[k-2].address,
                         f'lea rax, [rsp + 7]|mov qword ptr [rsp + 8], rax|lea rax, @{table:#x}|'
                         f'mov qword ptr [rsp + 0x10], rax|lea rax, {rsp(other)}|'
                         f'mov qword ptr {rsp(first)}, rax|mov rax, @0x64dfed0|'
                         f'mov qword ptr {rsp(first+8)}, rax|lea rax, [rsp + 8]|'
                         f'mov qword ptr {rsp(first+16)}, rax|lea rax, @{thunk:#x}|'
                         f'mov qword ptr {rsp(first+24)}, rax|lea rsi, @0x44f07a|'
                         f'lea rdx, {rsp(first)}|call {adapter:#x}')
                for offset, index in [(8, -1), (16, 1), (first+16, 7), (first+24, 9)]:
                    require(f.spills(f.code[k+12].address, offset)[0] == [f.code[k+index].address],
                            'reaching Expected and argument stores')
            results.append([hex(start), hex(pc), hex(first)])
        return dict(producers=results, argument=1, template='0x44f07a', format_adapter=hex(adapter),
                    path_targets=['0x141e8f0'])

    def kinds(self, a, refs):
        allow = {k: [x for x in range(256)
                     if (k + 0xe8) % 256 >= 0xfd and
                     ((x + 0xf6) % 256 >= 0x17 or not ((0x41fe01 >> ((x + 0xf6) % 256)) & 1))]
                 for k in range(256)}
        require([k for k, v in allow.items() if v] == [21, 22, 23], 'kind predicate')
        denied = [10, *range(19, 27), 32]
        require(all(set(range(256)) - set(allow[k]) == set(denied) for k in [21, 22, 23]),
                'config exclusions')
        out = []
        for s, pc, op in refs[a]:
            require(pc == s + 0x213 and op == 'lea', 'DbKind producer address')
            [(caller, call, form)] = refs[s]
            require(form == 'call', 'router only observed called directly')
            kind = self.flow(caller).ins[call-8].operands[1].imm
            self.seq(call-8, f'mov esi, {kind:#x}')
            self.origins(call, 'rsi', (call-8, 'rsi'))
            self.origins(s+0x11, 'rsi', (0, 'rsi'))
            self.seq(s+0x11, 'mov ebp, esi|mov byte ptr [rsp + 0xb], bpl')
            self.seq(s+0x1b4, 'mov r14, @0x64e0918')
            self.reloc(0x64e0918, 0x64f06c0)
            self.origins(s+0x1c7, 'r14', (s+0x1b4, 'r14'))
            for address in [s+0x1db, s+0x1fc]:
                self.origins(address, 'rbp', (s+0x11, 'rbp'))
            self.seq(s+0x1c7, 'movzx ecx, byte ptr [r14 + 0x48]|add cl, 0xf6|cmp cl, 0x17|'
                     f'jae {s+0x1fc:#x}|mov eax, 0x41fe01|shr eax, cl|add bpl, 0xe8|cmp bpl, 0xfd|'
                     f'setb cl|or cl, al|test cl, 1|je {s+0x206:#x}|movabs r12, 0x8000000000000000|'
                     f'jmp {s+0x29f:#x}|add bpl, 0xe8|cmp bpl, 0xfd|jb {s+0x1ed:#x}|'
                     'lea rax, [rsp + 0xb]|mov qword ptr [rsp + 0x108], rax|'
                     f'lea rax, @{a:#x}|mov qword ptr [rsp + 0x110], rax|lea rsi, @0x431b95|'
                     'lea rdi, [rsp + 0x58]|lea rdx, [rsp + 0x108]|call @0x64df6e8')
            # Reject any edge jumping around either predicate into the maker.
            f = self.flow(s)
            for i in f.code:
                q = i.address
                if s+0x1c7 < q <= s+0x236:
                    if q in (s+0x206, s+0x1ed):
                        expected = {s+0x1eb, s+0x204}
                    elif q == s+0x1fc:
                        expected = {s+0x1d2}
                    else:
                        expected = {f.code[f.ix[q]-1].address}
                    require(f.pred[q] == expected, 'no bypass of DbKind guard')
            require([i.address for i in f.code for operand in i.operands if
                     operand.type == cs.CS_OP_MEM and operand.mem.base == cs.x86.X86_REG_RSP
                     and not operand.mem.index and operand.mem.disp <= 11 < operand.mem.disp + operand.size]
                    == [s+0x13, s+0x206], 'stack byte store and borrow')
            require(f.spills(s+0x236, 0x110)[0] == [s+0x21a], 'DbKind function pointer')
            out.append(dict(start=hex(s), caller=hex(caller), call=hex(call), kind=kind,
                            admitted_config_bytes=len(allow[kind])))
        require(sorted(row['kind'] for row in out) == ([26, 27, 28] if a == 0x3d5ca00 else [21, 22, 23]),
                'observed kind list')
        possible = any(row['admitted_config_bytes'] for row in out)
        return dict(producers=out, argument=0, template='0x431b95', deny_config=denied,
                    path_targets=['0x141e8f0'] if possible else [], excluded=not possible)

    def shards(self, a, refs):
        [(s, pc, op)] = refs[a]
        [(caller, call, form)] = refs[s]
        require(op == 'lea' and form == 'call', 'shard caller and producer')
        if a == 0x44e5d80:
            first, loc, branch, search = 16, 0x648b960, 0x4469b39, 0x43cd5b0
            checks = [(0x4469a3f, 2, 0x4469aa9)]
            self.seq(0x44699ee, 'lea rbp, [rsp + 0x40]')
            self.origins(pc-5, 'rbp', (0x44699ee, 'rbp'))
            self.seq(pc-5, 'mov qword ptr [rsp + 0x10], rbp')
        else:
            first, loc, branch, search = 40, 0x64b7e90, 0x5a00a53, 0x59dbff0
            checks = [(0x5a0088c, 0, 0x5a00902), (0x5a00922, 1, 0x5a00988)]
            self.seq(pc-10, 'lea rax, [rsp + 0x40]|mov qword ptr [rsp + 0x28], rax')
        self.code(search)
        for store, tag, test in checks:
            self.seq(store, f'mov byte ptr [rsp + 0x40], {tag}')
            self.seq(test, f'call {search:#x}|test al, al|jne {branch:#x}')
            require(self.flow(s).spills(test, 0x40)[0] == [store], 'guard discriminant')
        self.seq(pc, f'lea rax, @{a:#x}|mov qword ptr {rsp(first+8)}, rax|lea rdi, @0x44dbf5|'
                 f'lea rdx, @{loc:#x}|lea rsi, {rsp(first)}|call @0x64df6b8')
        require(self.flow(s).spills(pc+31, 0x40)[0] == [k for k, _, _ in checks], 'panic discriminants')
        self.reloc(loc, 0x448051)
        require(self.b.read('.rodata', 0x448051, 17) == b'db/src/db_home.rs' and
                struct.unpack('<QII', self.b.read('.data.rel.ro', loc+8, 16)) == (17, 85, 13),
                'panic location')
        return dict(producers=[dict(start=hex(s), caller=hex(caller), call=hex(call), load=hex(pc),
                                    checks=[[hex(t), k] for _, k, t in checks])],
                    argument=0, template='0x44dbf5', path_targets=['0x5ca92d0', '0x5ca5c70'])

    def panic(self):
        # The format args pointer is even. The separate static-message arm
        # at 0x5c8131a cannot carry either shard callback.
        for slot, target in [(0x64df6b8, 0x1680e80), (0x64e1f30, 0x5c826c0),
                             (0x64ec5d8, 0x5c78380), (0x64ec640, 0x5c9b316), (0x64ec948, 0x5c9f150)]:
            self.reloc(slot, target)
        self.seq(0x1680e88, 'mov qword ptr [rbp - 0x10], rdi|mov qword ptr [rbp - 8], rsi|'
                 'lea rax, [rbp - 0x10]|mov qword ptr [rbp - 0x28], rax|'
                 'mov qword ptr [rbp - 0x20], rdx|mov word ptr [rbp - 0x18], 1|'
                 'lea rdi, [rbp - 0x28]|call @0x64e1f30')
        self.seq(0x5c826c8, 'movups xmm0, xmmword ptr [rdi]|movups xmmword ptr [rbp - 0x18], xmm0|'
                 'mov qword ptr [rbp - 8], rdi|lea rdi, [rbp - 0x18]|call @0x64ec5d8')
        self.seq(0x5c78380, 'push rbp|mov rbp, rsp|call 0x5c812d0')
        self.seq(0x5c812d9, 'mov rcx, qword ptr [rdi]|mov rax, qword ptr [rcx + 8]|test al, 1|'
                 'jne 0x5c8131a|mov qword ptr [rbp - 0x10], rdi|movabs rax, 0x8000000000000000|'
                 'mov qword ptr [rbp - 0x28], rax|mov rdx, qword ptr [rdi + 8]|'
                 'mov rax, qword ptr [rdi + 0x10]|movzx ecx, byte ptr [rax + 0x10]|'
                 'movzx r8d, byte ptr [rax + 0x11]|lea rsi, @0x64c31c0|lea rdi, [rbp - 0x28]|'
                 'call @0x64ec640')
        self.table(0x64c31c0, 32, 8, {24: 0x5ca5f50, 32: 0x5caa170, 40: 0x5caa0d0, 48: 0x5cad600})
        self.seq(0x5c9b32c, 'mov r15, rsi|mov r12, rdi|mov qword ptr [rbp - 0x48], rdi|'
                 'mov qword ptr [rbp - 0x40], rsi|mov qword ptr [rbp - 0x38], rdx|'
                 'push 1|pop rdi|call @0x64ec948|cmp al, 2|jne 0x5c9b416')
        self.seq(0x5c9f150, 'mov rax, @0x64dfe90|lock inc qword ptr [rax]|jle 0x5c9f17f|'
                 'mov al, 1|cmp byte ptr fs:[0xfffffffffffffba8], 0|jne 0x5c9f17e|'
                 'inc qword ptr fs:[0xfffffffffffffba0]|mov byte ptr fs:[0xfffffffffffffba8], dil|'
                 'mov al, 2|ret|xor eax, eax|ret')
        self.reloc(0x64dfe90, 0x6500090)
        # AL=2. The callback materializes the payload before either hook.
        self.reloc(0x64ec5a8, 0x64fffc8)
        self.reloc(0x64ec6d0, 0x5c844a0)
        self.reloc(0x64ec930, 0x5c9b059)
        self.code(0x5c844a0)
        self.code(0x5c9b059)
        self.seq(0x5c9b34f, 'mov r13, @0x64ec5a8|mov eax, dword ptr [r13]|cmp eax, 0x3ffffffd|'
                 'ja 0x5c9b404|lea ecx, [rax + 1]|lock cmpxchg dword ptr [r13], ecx|jne 0x5c9b404|'
                 'cmp qword ptr [r13 + 8], 0|jne 0x5c9b3ad')
        self.seq(0x5c9b404, 'mov rdi, @0x64ec5a8|call @0x64ec6d0|jmp 0x5c9b374')
        self.seq(0x5c9b38b, 'lea rdi, [rbp - 0x68]|mov qword ptr [rdi], rax|mov qword ptr [rdi + 8], rdx|'
                 'mov rax, qword ptr [rbp - 0x38]|mov qword ptr [rdi + 0x10], rax|'
                 'mov byte ptr [rdi + 0x18], bl|mov byte ptr [rdi + 0x19], r14b|call @0x64ec930')
        self.seq(0x5c9b3bd, 'lea rsi, [rbp - 0x68]|mov qword ptr [rsi], rax|mov qword ptr [rsi + 8], rdx|'
                 'mov rax, qword ptr [rbp - 0x38]|mov qword ptr [rsi + 0x10], rax|'
                 'mov byte ptr [rsi + 0x18], bl|mov byte ptr [rsi + 0x19], r14b|'
                 'mov rdi, qword ptr [r13 + 8]|mov rax, qword ptr [r13 + 0x10]|call qword ptr [rax + 0x28]')
        for pc in (0x5c9b37b, 0x5c9b3ad):
            self.seq(pc, 'mov r15, qword ptr [rbp - 0x48]|mov r12, qword ptr [rbp - 0x40]|'
                     'mov rdi, r15|call qword ptr [r12 + 0x28]')
        self.seq(0x5caa0d9, 'mov rbx, rdi|xor eax, eax|cmp rax, qword ptr [rdi]|jno 0x5caa131|'
                 'mov rax, qword ptr [rbx + 0x18]|mov qword ptr [rbp - 0x20], 0|'
                 'mov qword ptr [rbp - 0x18], 1|mov qword ptr [rbp - 0x10], 0|mov rax, qword ptr [rax]|'
                 'mov rdx, qword ptr [rax]|mov rcx, qword ptr [rax + 8]|lea rsi, @0x64c30f8|'
                 'lea rdi, [rbp - 0x20]|call @0x64df6f0')
        # AL=0. The abort text embeds the not-yet-formatted payload as arg 1.
        self.seq(0x5c9b416, 'movzx eax, al|test eax, eax|jne 0x5c9b45c|lea rax, [rbp - 0x38]|'
                 'lea rdx, [rbp - 0x68]|mov qword ptr [rdx], rax|lea rax, @0x5ca7310|'
                 'mov qword ptr [rdx + 8], rax|lea rax, [rbp - 0x48]|mov qword ptr [rdx + 0x10], rax|'
                 'lea rax, @0x5ca73a0|mov qword ptr [rdx + 0x18], rax|lea rsi, @0x447421|'
                 'lea rdi, [rbp - 0x29]|call 0x5cad560')
        self.code(0x5ca7310)
        self.seq(0x5cad56b, 'mov rcx, rdx|mov rdx, rsi|mov qword ptr [rbp - 0x20], rdi|'
                 'lea rbx, [rbp - 0x18]|mov qword ptr [rbp - 0x18], 0|lea rsi, @0x64c2ec0|'
                 'lea rdi, [rbp - 0x20]|call @0x64df6f0')
        self.forward(0x5ca73a0)
        self.seq(0x5ca5f50, 'xor eax, eax|cmp rax, qword ptr [rdi]|jno 0x5ca5f72|'
                 'mov rax, qword ptr [rdi + 0x18]|mov rax, qword ptr [rax]|'
                 'mov rdx, qword ptr [rax]|mov rcx, qword ptr [rax + 8]|'
                 'mov rdi, qword ptr [rsi]|mov rsi, qword ptr [rsi + 8]|jmp @0x64df6f0')
        # AL=1. Payload +48 returns null, so this message does not invoke a shard argument.
        self.origins(0x5c9b45f, 'r15', (0, 'rsi'))
        self.seq(0x5c9b45c, 'mov rdi, r12|call qword ptr [r15 + 0x30]|test rax, rax|push 1|pop rcx|'
                 'cmovne rcx, rax|cmove rdx, rax|lea rax, [rbp - 0x78]|mov qword ptr [rax], rcx|'
                 'mov qword ptr [rax + 8], rdx|lea rcx, [rbp - 0x38]|lea rdx, [rbp - 0x68]|'
                 'mov qword ptr [rdx], rcx|lea rcx, @0x5ca7310|mov qword ptr [rdx + 8], rcx|'
                 'mov qword ptr [rdx + 0x10], rax|lea rax, @0x5ca7380|mov qword ptr [rdx + 0x18], rax|'
                 'lea rsi, @0x44c08b|lea rdi, [rbp - 0x29]|call 0x5cad560')
        self.seq(0x5cad600, 'xor eax, eax|ret')
        self.seq(0x5ca7380, 'mov rax, rsi|mov rsi, qword ptr [rdi]|mov rdx, qword ptr [rdi + 8]|'
                 'mov rdi, rax|jmp @0x64df720')
        self.reloc(0x64df720, 0x167fa70)
        self.code(0x167fa70)
        # Concrete source for the global flag. It does not establish any
        # post-fork execution of a DB guard.
        self.reloc(0x64ec740, 'fork', 6)
        self.seq(0x5c85f02, 'call @0x64ec740|cmp eax, -1|je 0x5c860ec|mov r14d, eax|'
                 'test eax, eax|je 0x5c86b24')
        self.seq(0x5c86b24, 'mov rax, @0x64dfe90|movabs rcx, 0x8000000000000000|'
                 'lock or qword ptr [rax], rcx')

    def build(self, refs):
        self.common()
        self.panic()
        sites = []
        for a in sorted(ROOTS):
            site = self.tail(a)
            if a in VISITORS:
                more = self.visitor(a, refs[VISITORS[a][0]])
            elif a in KINDS:
                more = self.kinds(a, refs)
            else:
                more = self.shards(a, refs)
            sites.append(site | more)
        return sites


def scope():
    lines = (W / 'RE-009-i3910-storage-integration/sites.tsv').read_text().splitlines()
    rows = [row.split('\t') for row in lines if row.startswith('storage\t') and
            '\topen\tformatter_write_str\t' in row]
    require(len(rows) == 8 and {int(r[1], 16) for r in rows} == ROOTS, '8 Storage entries')
    return {int(r[1], 16): int(r[2], 16) for r in rows}


def validate(hits, slots, raw):
    expected = [(a, spec[0]+24, 8) for a, spec in VISITORS.items()]
    expected += [(v, slot, 8) for slot, v in GOT.items()]
    require(slots == sorted(expected), 'exact pointer destinations')
    require(not raw, 'unowned displacement candidates')
    refs = defaultdict(list)
    for target, owner, pc, op in hits:
        refs[target].append((owner, pc, op))
    tables = {row[0] for row in VISITORS.values()}
    primary = set(SHARDS) | set(KINDS) | tables
    makers = {s for a in primary for s, _, _ in refs[a]}
    require(set(refs) == primary | makers | (OUTER-set(GOT.values())) | set(GOT),
            'unexpected direct target or missing source')
    require(len(makers) == 42 and sum(len(refs[t]) for t in primary) == 43, 'all argument producers')
    require(all(op == ('lea' if a in primary else 'call') for a, _, _, op in hits),
            'direct transfer forms')
    require(sum(len(refs[t]) for t in makers) == 49 and len(hits) == 106, 'incoming edges')
    require({s for s, _, _ in refs[0x64e8c28]} == {0x3262b90} and
            {s for s, _, _ in refs[0x64e2f88]} == {0x1968f20}, 'secondary visitor roots')
    return refs


def collect(proof):
    tables = {row[0] for row in VISITORS.values()}
    targets = ROOTS | {t + j for t in tables for j in range(32)} | OUTER | set(GOT)
    hits, slots, raw, counts = census.scan(proof.b, targets)
    makers = {s for a, s, _, _ in hits if a in ROOTS or a in tables}
    require(not makers & targets, 'disjoint secondary scan')
    more, more_slots, more_raw, _ = census.scan(proof.b, makers)
    hits, slots, raw = sorted(hits+more), sorted(slots+more_slots), sorted(raw+more_raw)
    refs = validate(hits, slots, raw)
    for a, s, pc, op in hits:
        code = proof.code(s)
        item = next(i for i in code if i.address == pc)
        proof.seq(pc, fmt_op(item))
        if op == 'call':
            require(proof.b.dest(item) == GOT.get(a, a), 'incoming call destination')
        else:
            require(via_rip(item) == a, 'incoming data reference')
    for dest, addr, kind in slots:
        proof.reloc(addr, dest, kind)
    return refs, hits, slots, counts


def controls(b, refs, hits, slots):
    # Each mutation is local to a decoded input or reference list. The
    # pinned ELF and expected output stay untouched. Expect specific errors.
    def reject(label, pattern, callback):
        try:
            callback()
        except ValueError as e:
            require(str(e).startswith(pattern), f'wrong rejection for {label}: {e}')
            print('REJECT', label, '-', str(e))
            return
        raise ValueError(f'accepted mutation {label}')

    reject('extra formatter pointer', 'exact pointer', lambda: validate(
        hits, slots + [(0x3d5ca00, 0x64b7e90, 8)], []))
    reject('missing alternate root', 'unexpected direct', lambda: validate(
        [h for h in hits if h[0] != 0x64e8c28], slots, []))
    reject('additional direct call', 'unexpected direct', lambda: validate(
        hits + [(0x27731f0, 0x1fba100, 0x1fba153, 'call')], slots, []))
    reject('misdirected writer', 'relocation at 0x63f3d68', lambda:
           Check(b, {('slot', 0x63f3d68): (8, 0x5ca92d0)}).common())
    reject('wrong Expected', 'relocation at 0x646bde8', lambda:
           Check(b, {('slot', 0x646bde8): (8, 0x38db680)}).tail(0x38dba40))
    reject('removed argument', 'program 0x44f07a', lambda:
           Check(b, {('program', 0x44f07a): b'\x0einvalid type: \xc0\0'}).common())
    reject('method +32', '0x452a057 got', lambda:
           Check(b, {('op', 0x452a057): 'mov rcx, qword ptr [rcx + 0x20]'}).tail(0x38dba40))
    reject('different closure address', '0x37de6d7 got', lambda:
           Check(b, {('op', 0x37de6d7): 'lea rax, @0x2d49fb0'}).visitor(0x38dba40, refs[0x646bdd0]))
    reject('formatter metadata overwritten', '0x168065a got', lambda:
           Check(b, {('op', 0x168065a): 'mov qword ptr [rbp - 0x40], r14'}).common())
    reject('wrong kind', '0x38c2874 got', lambda:
           Check(b, {('op', 0x38c2874): 'mov esi, 0x15'}).kinds(0x3d5ca00, refs))
    reject('inverted kind test', '0x3d4c9c4 got', lambda:
           Check(b, {('op', 0x3d4c9c4): 'jae 0x3d4c9ad'}).kinds(0x3d5ca00, refs))
    reject('panic erased payload', 'relocation at 0x64c31e8', lambda:
           Check(b, {('slot', 0x64c31e8): (8, 0x5ca5f50)}).panic())
    reject('abort writer alias', 'relocation at 0x64c2ed8', lambda:
           Check(b, {('slot', 0x64c2ed8): (8, 0x5ca92d0)}).common())
    reject('wrong stderr descriptor', '0x5ca5ca5 got', lambda:
           Check(b, {('op', 0x5ca5ca5): 'mov edi, 1'}).common())


def export(name, data):
    body = data.encode()
    if opts.save:
        opts.save.mkdir(parents=True, exist_ok=True)
        (opts.save / name).write_bytes(body)
    else:
        require((HERE / name).read_bytes() == body, f'changed record {name}')
    print('SAVE' if opts.save else 'PASS', name, sha(body))


def tsv(header, rows):
    return header + '\n' + ''.join('\t'.join(map(str, row)) + '\n' for row in rows)


def main():
    expected = scope()
    require(u.SHA256 == NODE, 'expected target digest')
    b = Binary(json.loads((FP / 'inputs.json').read_text()))
    print('PASS node #115', NODE)
    print('Python', sys.version.split()[0], 'Capstone', cs.__version__,
          'scanner', 'scalar' if census.np is None else 'NumPy ' + census.np.__version__)
    proof = Check(b)
    refs, hits, slots, counts = collect(proof)
    print('PASS executable references', len(hits), 'relocation references', len(slots))
    sites = proof.build(refs)
    require({int(r['start'], 16): int(r['pc'], 16) for r in sites} == expected, 'site PCs')
    require(Counter(len(s['path_targets']) for s in sites) == {0: 1, 1: 5, 2: 2}, 'path outcomes')
    for s in sites:
        print('PASS', s['pc'], len(s['producers']), 'constructions, path targets',
              ', '.join(s['path_targets']) or 'excluded for all observed kinds')
    print('PASS checked FDEs', len(proof.fdes), 'instruction rows', len(proof.ins),
          'relocations', len(proof.relocations))
    controls(b, refs, hits, slots)
    records = dict(target=NODE, section_census=counts, sites=sites, programs=proof.progs,
                   writer_plus_24={hex(a): hex(v[1]) for a, v in WRITERS.items()},
                   relocations={hex(a): v for a, v in sorted(proof.relocations.items())},
                   panic_counter_return={'2': '0x5ca92d0', '0': '0x5ca5c70', '1': None})
    export('records.json', json.dumps(records, sort_keys=True, indent=2)+'\n')
    export('fde.tsv', tsv('start\tfde\tend\tbytes\tbody_sha256',
                          ([hex(a), *v] for a, v in sorted(proof.fdes.items()))))
    export('instructions.tsv', tsv('pc\tbytes\tdecoded_RIP_as_VA',
                                   ([hex(pc), *v] for pc, v in sorted(proof.ins.items()))))
    export('references.tsv', tsv('reference_to\towner\tpc_or_slot\tform',
                                 [[hex(a), hex(s), hex(pc), op] for a, s, pc, op in hits] +
                                 [[hex(a), '-', hex(slot), kind] for a, slot, kind in slots]))


if __name__ == '__main__':
    main()
