#!/usr/bin/env python3
"""Trace 43 Storage dependency fmt::Write sites on selected #115 producer paths."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=HERE.parents[2])
parser.add_argument('--save', type=Path, help='export a separate JSON record')
parser.add_argument('--scalar', action='store_true', help='disable optional NumPy acceleration')
opts = parser.parse_args()
ROOT = opts.root.resolve()
W = ROOT / 'research/work-items'
PREV = W / 'RE-009-i3910-formatter-paths'
FP = W / 'RE-009-i3910-indirect-fp'
DEP = W / 'RE-009-i3910-indirect-dep'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    ROOT / 'tools/reproduce.py': '7b648a9291010d70a338b3ed754a3f90c1f907713ff330a91ee1e8e93bdbdec8',
    ROOT / 'tools/elf_index.py': '41b74445445eb2ad4fda5f7699042ac06dae9cfa1a6262ef96b15fda7d8c4777',
    ROOT / 'tools/byte_progress.py': '464528f3d25d3d08634d6d49eaf54255d5b0b189c61f463c9c94871f0982b766',
    ROOT / 'tools/fde_extents.py': '26cf8a1f90cab39a6d309a53acdd31a275736ce0e860af8064175e2f647e5b73',
    DEP / 'records.json': '360027885eec30a55402b7bbb4e4c2cbb3112d6ec3049cd98019bb5315f395c0',
    PREV / 'verify.py': '4bbacadc028559179251e5b30509a6e1928b2e031c72547d63973189150fce85',
    PREV / 'census.py': '471490e6cd1fac0998bef3b50a0e9ad1867622884280bc8b654b673295f9e03c',
    FP / 'flow.py': '2832273e20d795c0248a875e13ad83f259345d8910e1bf654fd5c3bb783bf7c3',
    FP / 'bindings.py': 'eeabf3d8ccd7efc83d87604bfc529c5c69285f71f6193f2c986b6456d6e5b4a0',
    FP / 'inputs.json': '48b4f9785006ea987952a0817fc22ed8cab2e82fd9c6b0c196839ce034a5ec9a',
    ROOT / 'tools/unwind_compare_115.py': '3a15a9ddb3065cd96e8b01392ad2c00b6390b2575d788ecac8a098e21c4d06ba',
}
for path, digest in PINS.items():
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError('changed input ' + str(path.relative_to(ROOT)))

# Reuse the preceding packet's exact String, core writer and panic checks.
spec = importlib.util.spec_from_file_location('previous_formatters', PREV / 'verify.py')
old = importlib.util.module_from_spec(spec)
argv, sys.argv = sys.argv, ['previous_formatters', '--root', str(ROOT)]
sys.path.insert(0, str(PREV))
try:
    spec.loader.exec_module(old)
finally:
    sys.argv = argv
if opts.scalar:
    old.census.np = None
require, op, rsp, end = old.require, old.fmt_op, old.rsp, old.end
via_rip = old.via_rip
STRING, LIMIT = 0x141e8f0, 0x14cd3b0
PANIC = (0x5ca92d0, 0x5ca5c70)
WRITERS = {**{t: v[1] for t, v in old.WRITERS.items()},
           0x6433888: LIMIT, 0x6482698: LIMIT, 0x64b0ec0: LIMIT}
# Only short literals and sequential default placeholders occur in these programs.
EXTRA = {
    0x43b857: ('', ''),
    0x4304a5: ('', ': ', ''),
    0x435937: ('no checkpoints to load: ', ''),
    0x44b859: ('sleep_retry retried ', ' for sleep times ', ' last err ', ''),
    0x438861: ('rmp_from_slice: ', ': ', ''),
    0x44e417: ('savep ', ': ', ''),
    0x4325eb: ('zip_inner ', ': ', ''),
    0x44bf1f: ('tar_evm_checkpoints failed: ', ''),
    0x446a6b: ('invalid value: ', ', expected ', ''),
    0x43f060: ('book is crossed book=', ' bbo=', ' top_orders=', ''),
    0x44bac0: ('Book { halfs: ', ', oid_to_key: ', ', cloid_tracker: ', ', book_orders: ',
               ', asset: ', ', user_states: ', ' last_trade_px: ', ', total_sz: ', ' }'),
    0x442416: ('', ' @@ [self.round: ', '] @ [affected_validators: ', ']'),
    0x437bb6: ('', ' @@ [after_round: ', '] @ [until_block_hash: ', '] @ [lowest_parent_round: ',
               '] @ [request_reasons: ', '] @ [blocks_and_txs.len(): ', ']'),
    0x438db3: ('', ' WARN >>> ', ' @@ ', ' @@ [after_round: ', '] @ [until_block_hash: ',
               '] @ [lowest_parent_round: ', '] @ [request_reasons: ', ']\n\n')
}
old.TEMPLATES.update({a: tuple(x.encode() for x in parts) for a, parts in EXTRA.items()})
EXPECT = {0x6408c30: (0x1696970, 0x47b3f1, 1), 0x648c5b8: (0x43ccf40, 0x7d31d2, 46),
          0x64b8358: (0x59dbc20, 0x93a961, 19)}
SLOTS = {0x64e0a40: (0x5c3ee30, 12), 0x64e0a48: (0x5c3f000, 6), 0x64e01d0: (0x5c66f50, 2)}
CHECKPOINT = {
    0x23377f0: (0x25d3f20, 0x25d47ae, 0x2600610, 0x6433888, 0x25d40fe, 0x25d4123),
    0x457dcf0: (0x4468e30, 0x446968e, 0x41ca900, 0x6482698, 0x4468fe2, 0x4469002),
    0x5431b10: (0x59ffa30, 0x5a002be, 0x582a220, 0x64b0ec0, 0x59ffc0e, 0x59ffc33),
}
SETS = {0x23377f0: 0x25f8440, 0x457dcf0: 0x41c6d50, 0x5431b10: 0x50ede10,
        0x22f3c40: 0x25f8690, 0x22f52b0: 0x25f8d80, 0x2337730: 0x25f88e0, 0x5431bd0: 0x50ee060}
# Book panic producer, Book argument, map, UserState table, UserState, set table, set.
BOOKS = [
    (0x23d76c0, 0x23da46d, 0x241f050, 0x2d48240, 0x6433200, 0x241f4f0, 0x642fdd8, 0x2337730),
    (0x23d4790, 0x23d753d, 0x241e4b0, 0x2d49da0, 0x6433220, 0x241f5f0, 0x642fdd8, 0x2337730),
    (0x58e74c0, 0x58e88e3, 0x59404e0, 0x4d9b330, 0x64a16d0, 0x5941020, 0x64b6bc0, 0x5431bd0),
    (0x58e8970, 0x58e9d93, 0x5941250, 0x4d9b800, 0x64a1770, 0x5941850, 0x64b6bc0, 0x5431bd0),
]
MORE = {0x640bec0, 0x63f99c0, 0x63f99a0, 0x63fa258, 0x14cb630, 0x14cbe80, 0x14cca10,
        0x2600110, 0x25ffd10, *EXPECT, *SLOTS, *SETS, *(v for row in BOOKS for v in row[2:])}
def _strict_object_pairs_218_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


SCOPE = json.loads((DEP / 'records.json').read_bytes(), object_pairs_hook=_strict_object_pairs_218_2334)
ROWS = {(int(r['start'], 16), int(r['pc'], 16)): r for r in SCOPE['sites'] if r['mechanism'] == 'fmt_write'}
STARTS = {s for s, p in ROWS}


class Proof(old.Check):
    def __init__(self, binary, refs, changes=None):
        super().__init__(binary, changes)
        self.refs, self.outputs, self.paths = refs, {}, defaultdict(list)
        self.literals = {}

    def inst(self, pc):
        return next(i for i in self.code(self.body(pc)) if i.address == pc)

    def bytes_at(self, addr, expect):
        data = self.changes.get(('literal', addr), self.b.read('.rodata', addr, len(expect)))
        require(data == expect, f'literal {addr:#x}')
        self.literals[addr] = data.hex()

    def path(self, role, *addresses, **information):
        self.paths[role].append(dict(edges=list(map(hex, addresses)), **information))

    def assign(self, a, pc, route, targets, condition, **extra):
        rec = ROWS[a, pc]
        require((a, pc) not in self.outputs and rec['classification'] == 'dynamic' and not rec['targets']
                and rec['evidence']['slot'] == '0x18', 'scope and slot')
        self.seq(pc, rec['op'] + ' ' + rec['operands'])
        category = 'excluded' if not targets else 'writer' if len(targets) == 1 else 'conditional'
        self.outputs[a, pc] = dict(start=hex(a), pc=hex(pc), classification=category,
            global_binding='open', targets=list(map(hex, targets)),
            paths=list(extra.get('targets_by_path', {route: None})),
            assumptions=condition, **extra)

    def use(self, a, s, pc, form='lea'):
        require((s, pc, form) in self.refs[a], f'incoming use {a:#x} at {pc:#x}')

    def fixed_tail(self, a, addr, literal):
        self.bytes_at(addr, literal)
        count = str(len(literal)) if len(literal) < 10 else hex(len(literal))
        p = self.seq(a, 'mov rdi, qword ptr [rsi]|mov rax, qword ptr [rsi + 8]|'
                     f'mov rax, qword ptr [rax + 0x18]|lea rsi, @{addr:#x}|mov edx, {count}|jmp rax')
        require(p == a + 25 == end(self.code(a)[-1]), 'literal tail extent')

    def default(self):
        self.common()
        self.panic()
        # Formatter flags are at +16. Alternate bit 23 lives in byte +18.
        self.seq(0x16805a8, 'mov qword ptr [rbp - 0x38], 0x60000020')
        require(0x60000020 & 0x800000 == 0, 'default alternate bit')
        for table in (0x6433888, 0x6482698, 0x64b0ec0):
            self.table(table, 16, 8, {24: LIMIT})
        self.seq(LIMIT, 'mov rcx, qword ptr [rdi + 8]|test rcx, rcx|je 0x14cd3df|'
                 'mov rax, rcx|sub rax, rdx|jae 0x14cd3e5|xor eax, eax')
        self.seq(0x14cd3d0, 'cmp byte ptr [rsi + rcx], 0xbf|jg 0x14cd3e2|dec rcx|jne 0x14cd3d0|'
                 'xor edx, edx|jmp 0x14cd3e5|xor eax, eax|ret|mov rdx, rcx|'
                 'mov qword ptr [rdi + 8], rax|mov rax, qword ptr [rdi]|mov rdi, qword ptr [rax]|'
                 'mov rax, qword ptr [rax + 8]|mov rax, qword ptr [rax + 0x18]|jmp rax')
        self.reloc(0x64e0120, 0x1688720)
        self.seq(0x1688720, 'mov rax, qword ptr [rsi]|mov rsi, qword ptr [rsi + 8]|'
                 'mov rdx, qword ptr [rdi]|mov rcx, qword ptr [rdi + 8]|mov rdi, rax|jmp @0x64df6f0')

    def bound(self, a, table, callback):
        load = 'mov rax, @0x64e0120' if callback == 0x1688720 else f'lea rax, @{callback:#x}'
        self.seq(a, 'sub rsp, 0x28|mov qword ptr [rsp + 8], rsi|mov qword ptr [rsp + 0x10], 0x2710|'
                 f'mov qword ptr [rsp + 0x18], rdi|{load}|mov qword ptr [rsp + 0x20], rax|'
                 f'lea rsi, @{table:#x}|lea rdx, @0x43b857|lea rdi, [rsp + 8]|'
                 'lea rcx, [rsp + 0x18]|call @0x64df6f0')

    def checkpoint(self):
        for a, (parent, pc, wrap, table, origin, branch) in CHECKPOINT.items():
            self.use(a, parent, pc)
            self.reloc(0x64e1208, 0x15623e0)
            save = '' if a == 0x457dcf0 else 'mov qword ptr [rsp + 0x78], r14|'
            self.seq(origin-8, 'lea rdi, [rsp + 0x90]|mov r15, rsp|mov rsi, r15|mov rdx, r13|'
                     'mov rcx, rbp|xor r8d, r8d|call @0x64e1208|mov rax, qword ptr [rsp + 0xa0]|'
                     f'test rax, rax|{save}je {pc-12:#x}')
            self.seq(branch, f'je {pc-12:#x}')
            defs, moves, exc = self.flow(parent).definitions(pc+24, 'r15')
            require(len(defs) == 1 and defs[0][1] == 'rsp' and moves == [origin] and not exc,
                    'original rsp reaches inner pair')
            top = 0x20 if a == 0x457dcf0 else 0x18
            pair = top + 0x48
            self.seq(pc - 12, f'lea rax, [rsp + 0xa8]|mov qword ptr [rsp], rax|lea rax, @{a:#x}|'
                     'mov qword ptr [rsp + 8], rax|lea rax, @0x435937|'
                     f'mov qword ptr {rsp(pair)}, rax|mov qword ptr {rsp(pair+8)}, r15|'
                     f'lea rax, {rsp(pair)}|mov qword ptr {rsp(top)}, rax|lea rax, @{wrap:#x}|'
                     f'mov qword ptr {rsp(top+8)}, rax|lea rsi, @0x43b857|'
                     f'lea rdi, [rsp + 0x108]|lea rdx, {rsp(top)}|call @0x64df6e8')
            self.bound(wrap, table, 0x1688720)
            self.path(hex(a), parent, pc, pc+71, wrap, wrap+59, 0x1688720, a, SETS[a],
                      programs=['0x43b857', '0x43b857', '0x435937'], table=hex(table),
                      forwarding='initial budget 10000, forwards to 0x141e8f0 while budget remains')

    def argument(self, parent, pc, target, program, index, adapter, pointer=False):
        """From a real callback load to its store in a live, aligned argument array."""
        seq = self.code(parent)
        j = next(k for k, i in enumerate(seq) if i.address == pc)
        call_idx = next(k for k in range(j+1, j+22) if seq[k].mnemonic == 'call')
        call = seq[call_idx]
        require(self.b.dest(call) == adapter and index < len(EXTRA[program])-1, 'format adapter')
        self.seq(pc, ('mov' if pointer else 'lea') + f' rax, @{target:#x}')
        ptr = seq[j+1].operands[0].mem.disp
        first = ptr - (8+index*16)
        require(first >= 0 and first % 8 == 0, 'aligned arguments')
        self.seq(seq[j+1].address, f'mov qword ptr {rsp(ptr)}, rax')
        self.seq(seq[j-1].address, f'mov qword ptr {rsp(ptr-8)}, ' + op(seq[j-1]).split(', ')[1])
        require(seq[j-1].operands[1].type == old.cs.CS_OP_REG and seq[j-1].operands[1].size == 8,
                'argument pointer')
        if adapter == 0x141e3a0:
            fmt, argv = 'rsi', 'rdx'
            self.seq(call.address, 'call @0x64df6e8')
        elif adapter in (0x1680e80, 0x5c9b830):
            fmt, argv = 'rdi', 'rsi'
            self.seq(call.address, 'call @0x64df6b8' if adapter == 0x1680e80 else 'call @0x64e0ae8')
        elif adapter == 0x150b310:
            fmt, argv = 'rsi', 'rdx'
            self.seq(call.address, 'call @0x64e0b18')
        else:
            fmt, argv = 'rdi', 'rsi'
            self.seq(call.address, f'call {adapter:#x}')
        template = next(i for i in seq[j+2:call_idx] if via_rip(i) == program)
        self.seq(template.address, f'lea {fmt}, @{program:#x}')
        self.seq(seq[call_idx-1].address, f'lea {argv}, {rsp(first)}' if first else f'mov {argv}, rsp')
        block = seq[j-1:call_idx+1]
        # This is a conditional proof along the shown straight-line construction.
        # The earlier callbacks are allowed to return an error.
        require(all(i.mnemonic in ('mov', 'lea') for i in block[:-1]), 'contiguous argument construction')
        for i in block[3:-1]:
            dst = i.operands[0]
            if dst.type == old.cs.CS_OP_MEM:
                require(i.reg_name(dst.mem.base) == 'rsp' and not dst.mem.index and
                        (dst.mem.disp >= ptr+8 or dst.mem.disp + dst.size <= ptr-8), 'argument overwrite')
            else:
                require(i.reg_name(dst.reg) != 'rsp', 'stack changes in argument block')
        for i in seq[seq.index(template)+1:call_idx]:
            require(i.operands[0].type == old.cs.CS_OP_REG and
                    i.reg_name(i.operands[0].reg) != fmt, 'template register clobbered')
        return dict(start=hex(parent), reference=hex(pc), call=hex(call.address), argument=index,
                    first=hex(first), program=hex(program), adapter=hex(adapter))

    def retries(self):
        a = 0x15eae30
        uses = self.refs[a]
        require(len(uses) == 5, 'five retry call sites')
        for parent, pc, form in uses:
            require(form == 'lea', 'retry callback reference')
            self.paths['retry'].append(self.argument(parent, pc, a, 0x44b859, 1, 0x141e3a0))
        self.seq(a+14, 'mov rbx, rsi|mov r12, qword ptr [rdi]|mov r13, qword ptr [rdi + 8]|'
                 'mov rdi, qword ptr [rsi]|mov rax, qword ptr [rsi + 8]|lea rsi, @0x46eadc|'
                 'mov edx, 1|call qword ptr [rax + 0x18]|mov qword ptr [rsp], rbx|'
                 'mov byte ptr [rsp + 8], al|mov byte ptr [rsp + 9], 0|test r13, r13|je 0x15eaedc')
        self.seq(0x15eaeaa, 'mov al, 1|cmp byte ptr [rsp + 8], 0|jne 0x15eaecd|'
                 'mov rax, qword ptr [rsp]|mov rdi, qword ptr [rax]|mov rax, qword ptr [rax + 8]|'
                 'lea rsi, @0x46e84e|mov edx, 1|call qword ptr [rax + 0x18]')
        self.seq(0x15eaedc, 'mov ecx, eax|mov al, 1|test cl, cl|je 0x15eaeb3|jmp 0x15eaecd')
        self.bytes_at(0x46eadc, b'[')
        self.bytes_at(0x46e84e, b']')
        self.assign(a, 0x15eae5b, 'retry', [STRING], 'reaches retry delay argument')
        self.assign(a, 0x15eaeca, 'retry', [STRING], 'list and earlier writes succeed')

    def messages(self):
        routes = {0x5c3ee30: 'decode', 0x5c3f000: 'encode', 0x5c66f50: 'zip'}
        adapters = {0x150d950, 0x1742570, 0x26e2a40, 0x43034f0, 0x4775f40, 0x5101070}
        for a in adapters:
            self.seq(a, f'mov rdx, rsi|mov rsi, rdi|test dl, 1|jne {a+44:#x}|push rbx|'
                     'sub rsp, 0x20|lea rbx, [rsp + 8]|mov rdi, rbx|call @0x64df6e8')
        for slot, (a, n) in SLOTS.items():
            self.reloc(slot, a)
            uses = self.refs[slot]
            require(len(uses) == n, 'GOT formatter count')
            for parent, pc, form in uses:
                require(form == 'mov', 'GOT load')
                call = next(i for i in self.code(parent) if i.address > pc and i.mnemonic == 'call')
                adapter = self.b.dest(call)
                if adapter == 0x141e3a0:
                    require(a == 0x5c3ee30, 'direct archive site')
                    program, index = 0x4304a5, 0
                else:
                    require(adapter in adapters, 'even arguments wrapper')
                    program = {0x5c3ee30: 0x438861, 0x5c3f000: 0x44e417, 0x5c66f50: 0x4325eb}[a]
                    index = 1
                self.paths[routes[a]].append(self.argument(parent, pc, slot, program, index, adapter, True))
        self.seq(0x5c3ee30, 'sub rsp, 0x18|movzx eax, byte ptr [rdi]|lea rcx, @0x944260|'
                 'movsxd rax, dword ptr [rcx + rax*4]|add rax, rcx|jmp rax')
        self.seq(0x5c3f000, 'sub rsp, 0x28|mov rax, qword ptr [rdi]|movabs rcx, 0x8000000000000000|'
                 'xor rcx, rax|test rax, rax|mov eax, 4|cmovs rax, rcx|lea rcx, @0x944284|'
                 'movsxd rax, dword ptr [rcx + rax*4]|add rax, rcx|jmp rax')
        for a, table, arms in (
            (0x5c3ee30, 0x944260, [0x5c3ee47, 0x5c3ef49, 0x5c3eeb9, 0x5c3eef2, 0x5c3ee81,
                                  0x5c3ef83, 0x5c3efbd, 0x5c3ef0f, 0x5c3efd9]),
            (0x5c3f000, 0x944284, [0x5c3f030, 0x5c3f0e3, 0x5c3f089, 0x5c3f0c6, 0x5c3f06d])):
            self.bytes_at(table, struct.pack('<' + 'i'*len(arms), *(x-table for x in arms)))
            require(set(arms) <= {i.address for i in self.code(a)}, 'error dispatch boundaries')
            stack = 0x18 if a == 0x5c3ee30 else 0x28
            for arm, pc, text, literal in ([
                (3, 0x5c3ef0d, 0x944323, b'numeric cast found out of range'),
                (6, 0x5c3efd7, None, None), (8, 0x5c3eff4, 0x944342, b'depth limit exceeded')
            ] if a == 0x5c3ee30 else [
                (4, 0x5c3f087, None, None), (3, 0x5c3f0e1, 0x944342, b'depth limit exceeded'),
                (1, 0x5c3f0fe, 0x944356, b'attempt to serialize struct, sequence or map with unknown length')
            ]):
                if text is None:
                    off = ('0x10', '0x18') if a == 0x5c3ee30 else ('8', '0x10')
                    pattern = (f'mov rax, qword ptr [rdi + {off[0]}]|mov rdx, qword ptr [rdi + {off[1]}]|'
                               'mov rdi, qword ptr [rsi]|mov rcx, qword ptr [rsi + 8]|'
                               f'mov rcx, qword ptr [rcx + 0x18]|mov rsi, rax|add rsp, {stack:#x}|jmp rcx')
                else:
                    self.bytes_at(text, literal)
                    pattern = ('mov rdi, qword ptr [rsi]|mov rax, qword ptr [rsi + 8]|'
                               f'mov rax, qword ptr [rax + 0x18]|lea rsi, @{text:#x}|'
                               f'mov edx, {len(literal):#x}|add rsp, {stack:#x}|jmp rax')
                require(self.seq(arms[arm], pattern) == pc+2, 'writer tail')
                self.assign(a, pc, routes[a], [STRING], f'valid error selects jump-table index {arm}',
                            index=arm, table=hex(table), payload=literal.decode() if text else 'borrowed string')

    def expected_i32(self):
        a, table = 0x16f0f90, 0x640bec0
        self.fixed_tail(a, 0x945183, b'i32')
        self.table(table, 0, 1, {24: a})
        self.forward(0x5c57950)
        self.reloc(0x64e0910, 0x5c54c30)
        self.reloc(0x64e0900, 0x5c54bd0)
        self.reloc(0x64ec4f0, 0x5c55110)
        self.seq(0x1705987, 'lea rdx, @0x640bec0|lea rax, [rsp + 8]|lea rsi, [rsp + 7]|mov rbx, rdi|'
                 'mov rdi, rax|call @0x64e0910|jmp 0x17059c0|lea rdx, @0x640bec0|lea rax, [rsp + 7]|'
                 'mov rbx, rdi|mov rdi, rsi|mov rsi, rax|call 0x1704de0')
        self.seq(0x1704de9, 'mov rbx, rdx|mov r14, rsi|mov rsi, rdi|lea r15, [rsp + 8]|'
                 'mov rdi, r15|call 0x1704cd0|mov rdi, r15|mov rsi, r14|mov rdx, rbx|call @0x64e0900')
        for pc, adapter, program in ((0x1705987, 0x5c54c30, 0x446a6b), (0x17059a6, 0x5c54bd0, 0x44f07a)):
            self.use(table, 0x1705900, pc)
            self.seq(adapter, 'sub rsp, 0x48|mov qword ptr [rsp], rsi|mov qword ptr [rsp + 8], rdx|'
                     'mov rax, qword ptr [rdi + 0x10]|mov qword ptr [rsp + 0x40], rax|'
                     'movups xmm0, xmmword ptr [rdi]|movaps xmmword ptr [rsp + 0x30], xmm0|'
                     'lea rax, [rsp + 0x30]|mov qword ptr [rsp + 0x10], rax|mov rax, @0x64ec4f0|'
                     'mov qword ptr [rsp + 0x18], rax|mov rax, rsp|mov qword ptr [rsp + 0x20], rax|'
                     'lea rax, @0x5c57950|mov qword ptr [rsp + 0x28], rax|'
                     f'lea rdi, @{program:#x}|lea rsi, [rsp + 0x10]|call 0x5c54e00')
            self.path('i32', 0x1705900, pc, adapter, 0x5c54e00, 0x5c57950, table, a,
                      program=hex(program), argument=1)
        self.seq(0x5c54e09, 'mov rbx, rsi|mov r14, rdi|test bl, 1|jne 0x5c54e27|'
                 'lea rdi, [rsp + 8]|mov rsi, r14|mov rdx, rbx|call @0x64df6e8')
        self.assign(a, a+23, 'i32', [STRING], 'either error reaches the Expected argument')

    def panic_thunk(self):
        self.reloc(0x64df6a0, 0x1680c30)
        self.forward(0x1687260)
        self.seq(0x1680c38, 'mov qword ptr [rbp - 0x10], rdi|mov qword ptr [rbp - 8], rsi|'
                 'mov qword ptr [rbp - 0x20], rdx|mov qword ptr [rbp - 0x18], rcx|'
                 'lea rax, [rbp - 0x10]|mov qword ptr [rbp - 0x40], rax|lea rax, @0x1687590|'
                 'mov qword ptr [rbp - 0x38], rax|lea rax, [rbp - 0x20]|mov qword ptr [rbp - 0x30], rax|'
                 'lea rax, @0x1687260|mov qword ptr [rbp - 0x28], rax|lea rdi, @0x4304a5|'
                 'lea rsi, [rbp - 0x40]|mov rdx, r8|call @0x64df6b8')

    def infallible_pad(self):
        self.reloc(0x64df720, 0x167fa70)
        self.seq(0x167fa81, 'mov r13, rdx|mov r14d, dword ptr [rdi + 0x10]|'
                 'test r14d, 0x18000000|je 0x167fde0')
        require(0x60000020 & 0x18000000 == 0, 'no width or precision')
        self.seq(0x167fde0, 'mov rax, qword ptr [rdi]|mov rcx, qword ptr [rdi + 8]|'
                 'mov rcx, qword ptr [rcx + 0x18]|mov rdi, rax|mov rdx, r13|add rsp, 0x28|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|jmp rcx')
        self.seq(0x1696d50, 'mov rax, rsi|mov rcx, qword ptr [rdi]|mov rsi, qword ptr [rcx + 8]|'
                 'mov rdx, qword ptr [rcx + 0x10]|mov rdi, rax|jmp @0x64df720')
        self.seq(0x46dd7f0, 'mov rax, rsi|mov rsi, qword ptr [rdi]|mov rdx, qword ptr [rdi + 8]|'
                 'mov rdi, rax|jmp @0x64df720')
        for table, a, grow in ((0x6408be8, 0x1696aa0, 0x1695f80), (0x648c4f0, 0x43cd070, 0x43bd910),
                               (0x64b80b8, 0x59dbf00, 0x5963a10)):
            self.table(table, 24, 8, {24: a})
            self.seq(a+8, 'mov rbx, rdx|mov r14, rdi|mov rax, qword ptr [rdi]|'
                     'mov r15, qword ptr [rdi + 0x10]|sub rax, r15|cmp rdx, rax|'
                     f'ja {a+0x47:#x}|test rbx, rbx|je {a+0x32:#x}|mov rdi, qword ptr [r14 + 8]|'
                     'add rdi, r15|mov rdx, rbx|call @0x64df508|add r15, rbx|'
                     'mov qword ptr [r14 + 0x10], r15|xor eax, eax|add rsp, 8|'
                     'pop rbx|pop r12|pop r14|pop r15|ret|mov ecx, 1|mov r8d, 1|mov rdi, r14|'
                     f'mov r12, rsi|mov rsi, r15|mov rdx, rbx|call {grow:#x}|mov rsi, r12|'
                     f'mov r15, qword ptr [r14 + 0x10]|jmp {a+0x22:#x}')
            require([(i.address-a) for i in self.code(a) if i.mnemonic == 'ret'] == [0x46],
                    'only normal return clears AL')
        self.seq(0x1680666, 'call qword ptr [rbx + rax + 8]|test al, al|jne 0x16806af|'
                 'inc r15|mov qword ptr [rbp - 0x30], r15|jmp 0x1680550')
        self.seq(0x16806ab, 'xor eax, eax|jmp 0x16806b1|mov al, 1|add rsp, 0x38|pop rbx|'
                 'pop r12|pop r13|pop r14|pop r15|pop rbp|ret')

    def pad_source(self, seq, j, table):
        call = seq[j-2]
        parent = self.body(call.address)
        top = next(v for v in reversed(seq[:j-2]) if v.op_str.startswith('rdi, '))
        frame = top.operands[1].mem.disp
        self.seq(top.address, f'lea rdi, {rsp(frame)}')
        flags = next(i for i in reversed(seq[:j-2]) if i.op_str.startswith('qword ptr ' + rsp(frame+16) + ','))
        self.seq(flags.address, f'mov qword ptr {rsp(frame+16)}, 0x60000020')
        meta = next(i for i in reversed(seq[:j-2]) if i.op_str.startswith('qword ptr ' + rsp(frame+8) + ','))
        reg = meta.reg_name(meta.operands[1].reg)
        self.seq(meta.address, f'mov qword ptr {rsp(frame+8)}, {reg}')
        load = next(i for i in reversed(seq[:seq.index(meta)]) if op(i) == f'lea {reg}, @{table:#x}')
        self.seq(load.address, f'lea {reg}, @{table:#x}')
        f = self.flow(parent)
        self.origins(meta.address, reg, (load.address, reg))
        self.origins(call.address, 'rdi', (top.address, 'rdi'))
        for offset, source in [(8, meta), (16, flags)]:
            require(f.spills(call.address, frame+offset)[0] == [source.address], 'pad metadata and flags')
        return {'writer_table': hex(table), 'flags_store': hex(flags.address), 'table_store': hex(meta.address)}

    def pad_wrapper(self, call, writer):
        if call in (0x4428908, 0x4439a38):
            callback = 0x46dd7f0
            head = call - 39
            form = ('mov qword ptr [rsp + 0x48], rax|lea rsi, @0x648c4f0|lea rdx, @0x43b857|'
                    'lea rdi, [rsp + 0x1a0]|lea rcx, [rsp + 0x40]')
        else:
            callback = 0x1696d50
            head, form = {
                0x446824f: (0x4468228, 'mov qword ptr [rsp + 0x30], rax|lea rsi, @0x648c4f0|'
                            'lea rdx, @0x43b857|lea rdi, [rsp + 8]|lea r13, [rsp + 0x28]|mov rcx, r13'),
                0x4469a22: (0x44699f8, 'mov qword ptr [rsp + 0x30], rax|lea r12, @0x648c4f0|'
                            'lea rdx, @0x43b857|lea rdi, [rsp + 0x10]|lea r13, [rsp + 0x28]|'
                            'mov rsi, r12|mov rcx, r13'),
                0x5a0086a: (0x5a00846, 'mov qword ptr [rsp + 0x10], rax|lea rsi, @0x64b80b8|'
                            'lea rdx, @0x43b857|lea rdi, [rsp + 0x28]|lea rcx, [rsp + 8]')
            }[call]
        require(hex(writer) in form and self.seq(head, f'lea rax, @{callback:#x}|' + form) == call,
                'single pad callback')
        self.seq(call, 'call @0x64df6f0')
        return dict(writer_table=hex(writer), callback=hex(callback), program='0x43b857')

    def errors(self):
        self.infallible_pad()
        total = Counter()
        for table, (a, msg, n) in EXPECT.items():
            path = hex(a)
            self.table(table, 0, 1, {24: a})
            self.fixed_tail(a, {0x1696970: 0x47b3ec, 0x43ccf40: 0x7d0537, 0x59dbc20: 0x93a108}[a], b'Error')
            self.bytes_at(msg, b'a Display implementation returned an error unexpectedly')
            require(len(self.refs[table]) == n, 'Error metadata uses')
            other = 0
            for parent, pc, form in self.refs[table]:
                require(form == 'lea', 'Error constructor')
                location = {0x6408c30: 0x6408c18, 0x648c5b8: 0x648c520, 0x64b8358: 0x64b80e8}[table]
                writer = {0x6408c30: 0x6408be8, 0x648c5b8: 0x648c4f0, 0x64b8358: 0x64b80b8}[table]
                data = self.inst(pc+14).operands[1].mem.disp
                self.seq(pc-7, f'lea rdi, @{msg:#x}|lea rcx, @{table:#x}|lea r8, @{location:#x}|'
                         f'lea rdx, {rsp(data)}|mov esi, 0x37|call @0x64df6a0')
                seq = self.code(parent)
                previous = next(i for i in seq if end(i) == pc-7)
                require(previous.mnemonic in ('jmp', 'ret') or (previous.mnemonic == 'call' and
                        self.b.dest(previous) in (0x141e251, 0x1680bd0)), 'unexpected fallthrough to error')
                self.seq(previous.address, op(previous))
                edges = []
                for j, i in enumerate(seq):
                    if i.op_str != hex(pc-7):
                        continue
                    edges.append(i.address)
                    call = seq[j-2]
                    dest = self.b.dest(call)
                    self.seq(call.address, f'{op(call)}|test al, al|jne {pc-7:#x}')
                    proof = {}
                    if dest == 0x167fa70:
                        self.seq(call.address, 'call @0x64df720')
                        proof = self.pad_source(seq, j, writer)
                        classification = 'excluded at pad'
                    elif call.address in (0x4428908, 0x4439a38, 0x446824f, 0x4469a22, 0x5a0086a):
                        proof = self.pad_wrapper(call.address, writer)
                        classification = 'excluded via pad wrapper'
                    elif call.address == 0x4492abf:
                        proof = self.number_pad()
                        classification = 'excluded via numeric pad'
                    elif call.address in (0x5a20a45, 0x5a20b4b, 0x5a21096, 0x5a211a5):
                        proof = self.float_pad(call.address)
                        classification = 'excluded via float wrapper'
                    else:
                        classification = 'requires nonzero AL'
                        other += 1
                    total[classification] += 1
                    self.path(path, parent, call.address, i.address, pc, pc+24, 0x1680c30, 0x1687260, table, a,
                              producer=hex(dest), status=classification, **proof)
                require(bool(edges), 'error producer has a guard')
                if n == 1:
                    require(self.flow(parent).pred[pc-7] == set(edges), 'only pad guards this error path')
            self.assign(a, a+23, path, PANIC if other else [],
                        'prior call returns error, panic reaches argument 1, AL=2 or AL=0' if other else
                        'all checked guards follow infallible String writes on these routes')
        require(total == {'excluded at pad': 44, 'excluded via pad wrapper': 5,
                          'excluded via numeric pad': 1, 'excluded via float wrapper': 4,
                          'requires nonzero AL': 13}, 'error guards')

    def warnings(self):
        self.reloc(0x64e0b18, 0x150b310)
        self.reloc(0x64e0ae8, 0x5c9b830)
        for parent, pc, wrapper, a, program, index, adapter in (
            (0x2e11b00, 0x2e12d3d, 0x2600110, 0x22f3c40, 0x442416, 2, 0x150b310),
            (0x2e098e0, 0x2e0c488, 0x25ffd10, 0x22f52b0, 0x438db3, 6, 0x5c9b830),
            (0x2e098e0, 0x2e0c5f5, 0x25ffd10, 0x22f52b0, 0x437bb6, 4, 0x150b310)):
            self.use(wrapper, parent, pc)
            self.use(a, wrapper, wrapper+23)
            self.bound(wrapper, 0x6433888, a)
            producer = self.argument(parent, pc, wrapper, program, index, adapter)
            self.path(hex(a), wrapper, wrapper+59, a, SETS[a], producer=producer, table='0x6433888',
                      condition='logger reaches supplied callback, outer sink unresolved')

    def linear(self, a, first, last):
        """No other incoming CFG edge past first through last, inclusive."""
        f = self.flow(a)
        for j in range(f.ix[first]+1, f.ix[last]+1):
            pc = f.code[j].address
            require(f.pred[pc] == {f.code[j-1].address}, f'unexpected predecessor at {pc:#x}')

    def sets(self):
        for address, literal in ((0x46eadb, b'{'), (0x46e84c, b'}'), (0x46e7bb, b', '),
                                 (0x46e7c7, b'\n'), (0x459fb0, b'Some'), (0x46e7c4, b'(')):
            self.bytes_at(address, literal)
        for a, e in SETS.items():
            role = hex(a)
            writers = PANIC if a in (0x2337730, 0x5431bd0) else [LIMIT]
            if a == 0x22f52b0:
                self.seq(0x22f52c1, 'mov r15, rsi|mov r13, qword ptr [rdi]|cmp dword ptr [r13], 1|'
                         'jne 0x22f5305|mov r14, qword ptr [r15]|mov rbp, qword ptr [r15 + 8]|'
                         'mov r12, qword ptr [rbp + 0x18]|lea rsi, @0x459fb0|mov edx, 4|mov rdi, r14|'
                         'call r12|mov bl, 1|test al, al|je 0x22f532f')
                self.seq(0x22f532f, 'test byte ptr [r15 + 0x12], 0x80|jne 0x22f540b|lea rsi, @0x46e7c4|'
                         'mov edx, 1|mov rdi, r14|call r12|test al, al|jne 0x22f52f1|lea rsi, @0x46eadb|'
                         'mov edx, 1|mov rdi, r14|call r12|mov qword ptr [rsp + 0x10], r15|'
                         'mov byte ptr [rsp + 0x18], al|mov byte ptr [rsp + 0x19], 0')
                self.seq(0x22f53be, 'lea rdi, [rsp + 0x10]|lea rsi, [rsp + 0x38]|call 0x25f8d80')
                self.origins(0x22f5362, 'r15', (0, 'rsi'))
                self.use(e, a, 0x22f54e6, 'call')
                require(self.flow(a).pred[0x22f540b] == {0x22f5334}, 'alternate entry')
                call, frame, store, zero = 0x22f53c8, 16, 0x22f5362, 0x22f536b
            else:
                save, formatter = (('mov rbx, rsi|mov r14, qword ptr [rdi]', 'rbx') if a == 0x22f3c40 else
                                   ('mov r14, rsi|mov rbx, rdi', 'r14'))
                self.seq(a+7, save + '|mov rdi, qword ptr [rsi]|mov rax, qword ptr [rsi + 8]|'
                         'lea rsi, @0x46eadb|mov edx, 1|call qword ptr [rax + 0x18]|'
                         f'mov qword ptr [rsp], {formatter}|mov byte ptr [rsp + 8], al|mov byte ptr [rsp + 9], 0')
                self.seq(a+0x7d, f'mov rdi, rsp|lea rsi, [rsp + 0x10]|call {e:#x}|mov al, 1|'
                         f'cmp byte ptr [rsp + 8], 0|jne {a+0xad:#x}|mov rax, qword ptr [rsp]|'
                         'mov rdi, qword ptr [rax]|mov rax, qword ptr [rax + 8]|lea rsi, @0x46e84c|'
                         'mov edx, 1|call qword ptr [rax + 0x18]')
                call, frame, store, zero = a+0x85, 0, a+0x23, a+0x2b
                self.origins(store, formatter, (0, 'rsi'))
                if a in STARTS:
                    self.assign(a, a+0x20, role, writers, 'default argument reaches set', payload='{')
                    self.assign(a, a+0xaa, role, writers, 'set state+8 reports success', payload='}')
            self.use(e, a, call, 'call')
            f = self.flow(a)
            for off, origin in ((frame, store), (frame+8, zero)):
                require(f.spills(call, off) == ([origin], []), 'set state before iteration')
            self.seq(e+0x11, 'mov rbx, rdi')
            self.origins(e+0x59, 'rbx', (0, 'rdi'))
            self.origins(e+0x1c4, 'r14', (e+0x59, 'r14'))
            step = self.b.dest(self.inst(e+0x4b))
            item = self.b.dest(self.inst(e+0xa7))
            self.seq(e+0x46, f'lea rdi, [rsp + 0x50]|call {step:#x}|test rax, rax|je {e+0x234:#x}|'
                     'mov r14, qword ptr [rbx]|movzx ecx, byte ptr [rbx + 9]|test byte ptr [rbx + 8], 1|'
                     f'mov qword ptr [rsp + 0x10], rax|mov bpl, 1|jne {e+0x13d:#x}|'
                     f'test byte ptr [r14 + 0x12], 0x80|jne {e+0xb1:#x}|cmp cl, 1|jne {e+0x9f:#x}|'
                     'mov rdi, qword ptr [r14]|mov rax, qword ptr [r14 + 8]|lea rsi, @0x46e7bb|'
                     'mov edx, 2|call qword ptr [rax + 0x18]')
            self.seq(e+0x9f, f'lea rdi, [rsp + 0x10]|mov rsi, r14|call {item:#x}|jmp {e+0x13b:#x}|'
                     f'test cl, 1|jne {e+0xd3:#x}|mov rdi, qword ptr [r14]|mov rax, qword ptr [r14 + 8]|'
                     'lea rsi, @0x46e7c7|mov edx, 1|call qword ptr [rax + 0x18]')
            self.linear(e, e+0x46, e+0x91)
            self.linear(e, e+0xb1, e+0xc9)
            require(self.flow(e).pred[e+0xb1] == {e+0x77}, 'only alternate enters newline arm')
            self.seq(e+0x13b, 'mov ebp, eax|mov byte ptr [rbx + 8], bpl|mov byte ptr [rbx + 9], 1|'
                     f'lea rdi, [rsp + 0x50]|call {step:#x}|test rax, rax|je {e+0x234:#x}|'
                     f'lea r15, [rsp + 0x50]|lea r13, [rsp + 0x10]|jmp {e+0x19c:#x}')
            self.seq(e+0x17d, 'mov r12d, eax|mov byte ptr [rbx + 8], r12b|mov byte ptr [rbx + 9], 1|'
                     f'mov rdi, r15|call {step:#x}|mov ebp, r12d|test rax, rax|je {e+0x234:#x}|'
                     f'mov qword ptr [rsp + 0x10], rax|mov r12b, 1|test bpl, 1|jne {e+0x180:#x}|'
                     f'test byte ptr [r14 + 0x12], 0x80|jne {e+0x1e0:#x}|mov rdi, qword ptr [r14]|'
                     'mov rax, qword ptr [r14 + 8]|mov edx, 2|lea rsi, @0x46e7bb|call qword ptr [rax + 0x18]|'
                     f'mov r12b, 1|test al, al|jne {e+0x180:#x}|mov rdi, r13|mov rsi, r14|'
                     f'call {item:#x}|jmp {e+0x17d:#x}')
            self.linear(e, e+0x19c, e+0x1c4)
            self.assign(e, e+0x91, role, [], 'state+9 initialized to zero, first comma needs one',
                        payload=', ', zero_store=hex(zero), entries_call=hex(call))
            self.assign(e, e+0xc9, role, [], 'alternate clear on default program, newline needs alternate',
                        payload='\n', flags_store='0x16805a8', entries_call=hex(call))
            self.assign(e, e+0x1c4, role, writers, 'next item exists after prior success, compact format',
                        payload=', ', iterator=hex(step), element=hex(item), entries_call=hex(call))

    def books(self):
        self.reloc(0x64e1ec0, 0x167e3c0)
        self.reloc(0x64e1280, 0x167e270)
        self.reloc(0x64dfad0, 0x167d950)
        self.bytes_at(0x46e7bd, b': ')
        self.bytes_at(0x46e7b8, b' { ')
        self.seq(0x167e281, 'mov rbx, rdi|mov r15b, 1|cmp byte ptr [rdi + 8], 0|je 0x167e2a3|'
                 'mov byte ptr [rbx + 8], r15b|mov rax, rbx|add rsp, 0x38|pop rbx|pop r12|'
                 'pop r13|pop r14|pop r15|pop rbp|ret|cmp byte ptr [rbx + 0xa], 0|jne 0x167e39e|'
                 'mov r14, qword ptr [rbx]|test byte ptr [r14 + 0x12], 0x80|'
                 'movzx eax, byte ptr [rbx + 9]|jne 0x167e2fe|test al, al|je 0x167e2e8')
        self.seq(0x167e2e8, 'mov rdi, rsi|mov rsi, r14|call qword ptr [rdx + 0x18]|test al, al|'
                 'jne 0x167e28d|mov rdi, qword ptr [r14]|mov rax, qword ptr [r14 + 8]|jmp 0x167e37b')
        self.seq(0x167e37b, 'lea rsi, @0x46e7bd|mov edx, 2|call qword ptr [rax + 0x18]|test al, al|'
                 'jne 0x167e28d|mov byte ptr [rbx + 0xa], 1|xor r15d, r15d|jmp 0x167e28d')
        self.seq(0x167e3cf, 'mov r14, r8|mov r15, rcx|mov rbx, rdi|call @0x64e1280|mov r12b, 1|'
                 'cmp byte ptr [rbx + 8], 0|jne 0x167e462|cmp byte ptr [rbx + 0xa], 0|'
                 'je 0x167e47a|mov rsi, qword ptr [rbx]|test byte ptr [rsi + 0x12], 0x80|jne 0x167e407|'
                 'mov rdi, r15|call qword ptr [r14 + 0x18]|test al, al|je 0x167e45b|jmp 0x167e462')
        self.seq(0x167e45b, 'mov byte ptr [rbx + 0xa], 0|xor r12d, r12d|mov byte ptr [rbx + 8], r12b|'
                 'mov byte ptr [rbx + 9], 1')
        self.seq(0x167d961, 'mov rbx, rdi|mov r12b, 1|cmp byte ptr [rdi + 8], 0|je 0x167d987')
        self.seq(0x167d987, 'mov qword ptr [rbp - 0x40], rcx|mov qword ptr [rbp - 0x38], r8|'
                 'mov r15, qword ptr [rbx]|test byte ptr [r15 + 0x12], 0x80|movzx eax, byte ptr [rbx + 9]|'
                 'jne 0x167da11|mov r14, rsi|mov r13, rdx|movzx edx, al|xor rdx, 3|lea rcx, @0x46e7bb|'
                 'lea rsi, @0x46e7b8|test al, al|cmovne rsi, rcx|mov rdi, qword ptr [r15]|'
                 'mov rax, qword ptr [r15 + 8]|call qword ptr [rax + 0x18]|test al, al|jne 0x167d96d|'
                 'mov rdi, qword ptr [r15]|mov rax, qword ptr [r15 + 8]|mov rsi, r14|mov rdx, r13|'
                 'call qword ptr [rax + 0x18]|test al, al|jne 0x167d96d|mov rdi, qword ptr [r15]|'
                 'mov rax, qword ptr [r15 + 8]|lea rsi, @0x46e7bd|mov edx, 2|call qword ptr [rax + 0x18]|'
                 'test al, al|jne 0x167d96d|mov rdi, qword ptr [rbp - 0x40]|mov rsi, r15|'
                 'mov rax, qword ptr [rbp - 0x38]|call qword ptr [rax + 0x18]')
        for parent, pc, book, mapping, table, user, keys, a in BOOKS:
            self.use(book, parent, pc)
            producer = self.argument(parent, pc, book, 0x43f060, 0, 0x1680e80)
            self.seq(book+0x0f, 'mov rbx, qword ptr [rsi]')
            self.seq(book+0x38, 'lea rcx, [rax + 0xe8]|mov qword ptr [rsp + 0x28], rcx')
            self.seq(book+0x67, 'mov r14, qword ptr [rsi + 8]')
            self.origins(book+0x67, 'rsi', (0, 'rsi'))
            self.use(mapping, book, book+0x125)
            self.seq(book+0x118, 'lea rax, [rsp + 0x28]|mov qword ptr [rsp + 0x90], rax|'
                     f'lea rax, @{mapping:#x}|mov qword ptr [rsp + 0x98], rax')
            self.seq(book+0x16c, 'lea rdx, @0x44bac0|lea rcx, [rsp + 0x40]|mov rdi, rbx|'
                     'mov rsi, r14|call @0x64df6f0')
            self.origins(book+0x17e, 'rdi', (book+0x0f, 'rbx'))
            self.origins(book+0x17e, 'rsi', (book+0x67, 'r14'))
            for offset, store in ((0x28, 0x3f), (0x90, 0x11d), (0x98, 0x12c)):
                require(self.flow(book).spills(book+0x17e, offset) == ([book+store], []), 'Book argument 5')
            self.seq(mapping+14, 'mov rbx, rsi|mov r14, qword ptr [rdi]|mov rdi, qword ptr [rsi]|'
                     'mov rax, qword ptr [rsi + 8]|lea rsi, @0x46eadb|mov edx, 1|call qword ptr [rax + 0x18]|'
                     'mov qword ptr [rsp], rbx|mov byte ptr [rsp + 8], al|mov word ptr [rsp + 9], 0')
            ktable, kfn, name, field = ((0x64330c0, 0x24a64c0, 0x5ee100, 0x5ed2e6) if a == 0x2337730 else
                                        (0x64a1670, 0x53d4e10, 0x938530, 0x937d06))
            self.seq(mapping+0xf4, f'lea rbx, @{ktable:#x}|lea r14, @{table:#x}|mov r15, rsp|'
                     'lea r12, [rsp + 0x58]|lea r13, [rsp + 0x60]|mov rbp, @0x64e1ec0')
            self.seq(mapping+0x17f, 'mov qword ptr [rsp + 0x58], rax|mov qword ptr [rsp + 0x60], rdx|'
                     'mov rdi, r15|mov rsi, r12|mov rdx, rbx|mov rcx, r13|mov r8, r14|call rbp')
            for reg, off, source in (('rbp', 0x10f, 'rbp'), ('r8', 0xfb, 'r14'), ('rdx', 0xf4, 'rbx'),
                                     ('rdi', 10, 'rsp'), ('rcx', 0x10a, 'r13')):
                self.origins(mapping+0x198, reg, (mapping+off, source))
            require(self.flow(mapping).spills(mapping+0x198, 0) == ([mapping+0x2a], []), 'map Formatter')
            self.table(ktable, 8, 8, {24: kfn})
            self.table(table, 8, 8, {24: user})
            self.table(keys, 24, 8, {24: a})
            self.bytes_at(name, b'UserState')
            self.bytes_at(field, b'book_order_keys')
            self.seq(user+11, 'mov r14, rsi|mov rbx, qword ptr [rdi]|lea r15, [rbx + 0x40]|'
                     'lea rax, [rbx + 0x20]|mov qword ptr [rsp + 0x10], rax|mov rdi, qword ptr [rsi]|'
                     f'mov rax, qword ptr [rsi + 8]|lea rsi, @{name:#x}|mov edx, 9|call qword ptr [rax + 0x18]|'
                     'mov qword ptr [rsp], r14|mov byte ptr [rsp + 8], al|mov byte ptr [rsp + 9], 0|'
                     f'lea rsi, @{field:#x}|lea r8, @{keys:#x}|mov r12, @0x64dfad0|mov r14, rsp|'
                     'mov edx, 0xf|mov rdi, r14|mov rcx, r15|call r12')
            self.path(hex(a), book, book+0x17e, mapping, mapping+0x198, 0x167e3c0, 0x167e3fd, table,
                      user, user+0x64, 0x167d950, 0x167da09, keys, a, SETS[a], producer=producer,
                      argument=5, program='0x44bac0', key=hex(kfn),
                      condition='panic payload formatted, user_states has entry and earlier writes succeed')

    def quote_error(self):
        # Conditional instruction witness. First 16-byte string view contains the one byte 0.
        # Leading/terminal checks keep it nonempty. The quoter rejects NUL before conversion.
        self.seq(0x150caf2, 'mov rax, rdi|add rdi, rsi|test rsi, rsi|je 0x150cc49|mov r8, @0x64dfc30|'
                 'xor edx, edx|mov rsi, rax|jmp 0x150cb39')
        self.seq(0x150cb39, 'mov r10, rsi|mov rcx, rdx|movzx r9d, byte ptr [rsi]|test r9b, r9b|'
                 'js 0x150cb50|lea rsi, [r10 + 1]|jmp 0x150cbc0')
        self.seq(0x150cbc0, 'mov rdx, rsi|sub rdx, r10|add rdx, rcx|lea r10d, [r9 - 9]|'
                 'cmp r10d, 5|jb 0x150cb30|cmp r9d, 0x20|je 0x150cb30|cmp r9d, 0x80|jb 0x150cc50')
        self.seq(0x150cc50, 'cmp rsi, rdi|je 0x150cd7e')
        self.seq(0x150cd7e, 'sub rdx, rcx|add rax, rcx|pop rbx|pop rbp|ret')
        require(((-9) & 0xffffffff) >= 5, 'NUL below ASCII whitespace')
        self.reloc(0x64e0a60, 0x5c67050)
        self.seq(0x5c6705e, 'test rcx, rcx|je 0x5c6742b|mov rbx, rcx|mov r15, rdx|'
                 'cmp byte ptr [rsi], 0|je 0x5c67464')
        self.seq(0x5c67464, 'xor eax, eax|nop word ptr cs:[rax + rax]|cmp rbx, rax|je 0x5c67076|'
                 'cmp byte ptr [r15 + rax], 0|lea rax, [rax + 1]|jne 0x5c67470|'
                 'movabs rax, 0x8000000000000000|inc rax|mov qword ptr [rdi], rax|jmp 0x5c674cc')
        self.seq(0x5c674cc, 'mov rax, rdi|add rsp, 0x28|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        self.seq(0x154104e, 'mov qword ptr [rsp + 0x38], rdi|mov rbx, qword ptr [rsi]|'
                 'mov rax, qword ptr [rsi + 8]|mov qword ptr [rsp + 8], rax|cmp rbx, rax|je 0x1541247|'
                 'mov r14, rsi|mov rax, qword ptr [rsi + 0x18]|mov qword ptr [rsp + 0x30], rax|'
                 'movabs rax, 0x8000000000000001|mov rcx, qword ptr [rsi + 0x10]|'
                 'mov qword ptr [rsp + 0x48], rcx|lea rbp, [rsp + 0x50]|inc rax|'
                 'mov qword ptr [rsp + 0x40], rax|jmp 0x15410ae')
        self.seq(0x15410ae, 'lea r12, [rbx + 0x10]|mov qword ptr [r14], r12|mov r15, qword ptr [rbx]|'
                 'mov r13, qword ptr [rbx + 8]|mov rdi, r15|mov rsi, r13|call 0x150caf0|'
                 'test rdx, rdx|je 0x15410a0|mov rax, qword ptr [rsp + 0x48]|mov rsi, qword ptr [rax]|'
                 'mov rdi, rbp|mov rdx, r15|mov rcx, r13|call @0x64e0a60|mov r15, qword ptr [rsp + 0x50]|'
                 'movabs rax, 0x8000000000000001|cmp r15, rax|je 0x154123f')
        self.seq(0x154123f, 'mov rax, qword ptr [rsp + 0x30]|mov byte ptr [rax], 1|'
                 'mov rax, qword ptr [rsp + 0x38]|mov qword ptr [rax], 0|mov qword ptr [rax + 8], 8|'
                 'mov qword ptr [rax + 0x10], 0|add rsp, 0x68|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        self.seq(0x15b0461, 'mov rbx, rdi|movabs r12, 0x8000000000000000|mov qword ptr [rsp + 0x20], rsi|'
                 'mov byte ptr [rsp + 0xf], 0|mov qword ptr [rsp + 0x40], rdx|mov qword ptr [rsp + 0x48], rcx|'
                 'lea rax, [rsp + 0x20]|mov qword ptr [rsp + 0x50], rax|lea rax, [rsp + 0xf]|'
                 'mov qword ptr [rsp + 0x58], rax|lea rdi, [rsp + 0x28]|lea rsi, [rsp + 0x40]|'
                 'call 0x1541040|cmp byte ptr [rsp + 0xf], 1|jne 0x15b04f5|mov r14, qword ptr [rsp + 0x30]|'
                 'mov r15, qword ptr [rsp + 0x38]|test r15, r15|je 0x15b05a2')
        self.seq(0x15b05a2, 'mov rax, qword ptr [rsp + 0x28]|test rax, rax|je 0x15b05f8')
        self.seq(0x15b05f8, 'mov qword ptr [rbx], r12|mov rax, rbx|add rsp, 0xa8|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        self.path('quote', 0x15b0450, 0x1541040, 0x150caf0, 0x15410dd, 0x5c67050, 0x5c67491,
                  0x154123f, 0x15b05f8, input='first view contains one NUL byte, quoter option zero',
                  quote_sentinel='0x8000000000000001', output='0x8000000000000000',
                  limitation='helper-local witness only, upstream feasibility unproved')

    def shlex(self):
        self.quote_error()
        self.fixed_tail(0x14ca700, 0x464a88, b'Nul')
        self.fixed_tail(0x5c66f50, 0x947209, b'cannot shell-quote string containing nul byte')
        self.table(0x63f99c0, 0, 1, {24: 0x14ca700, 32: 0x5c66f50, 48: 0x14c5870})
        self.table(0x63f99a0, 0, 1, {24: 0x5c66f50})
        self.reloc(0x63f99e8, 0x63f99a0)
        self.reloc(0x63fa260, 0x14cb630)
        self.reloc(0x64df480, 0x6355830)
        self.seq(0x14c5870, 'xor eax, eax|ret')
        self.seq(0x14cca10, 'push rbx|sub rsp, 0x30|mov rbx, rsp|mov rdi, rbx|call @0x64e00b8|'
                 'mov rdi, rbx|call 0x14cbe80|add rsp, 0x30|pop rbx|ret')
        self.seq(0x14cbe85, 'lea rax, @0x63fa258|mov qword ptr [rsp + 8], rax|'
                 'movups xmm0, xmmword ptr [rdi]|movups xmm1, xmmword ptr [rdi + 0x10]|'
                 'movups xmm2, xmmword ptr [rdi + 0x20]|movups xmmword ptr [rsp + 0x10], xmm0|'
                 'movups xmmword ptr [rsp + 0x20], xmm1|movups xmmword ptr [rsp + 0x30], xmm2|'
                 'mov edi, 0x38|call @0x64df480|test rax, rax|je 0x14cbee4|mov rcx, qword ptr [rsp + 0x38]|'
                 'mov qword ptr [rax + 0x30], rcx|movups xmm0, xmmword ptr [rsp + 8]|'
                 'movups xmm1, xmmword ptr [rsp + 0x18]|movups xmm2, xmmword ptr [rsp + 0x28]|'
                 'movups xmmword ptr [rax + 0x20], xmm2|movups xmmword ptr [rax + 0x10], xmm1|'
                 'movups xmmword ptr [rax], xmm0|add rsp, 0x40|pop rbx|ret')
        self.seq(0x14cb630, 'lea rax, [rdi + 0x38]|lea rdx, @0x63f99c0|ret')
        self.seq(0x1455e50, 'mov rax, qword ptr [rdi]|mov rcx, qword ptr [rdi + 8]|'
                 'mov rcx, qword ptr [rcx + 0x20]|mov rdi, rax|jmp rcx')
        self.use(0x14cca10, 0x15028f0, 0x1502ad5, 'call')
        self.use(0x14cca10, 0x38c40f0, 0x38c49d6, 'call')
        self.seq(0x1502a38, 'lea rcx, [rsp + 0x48]|mov byte ptr [rsp + 0x48], 0|'
                 'lea rdi, [rsp + 0x58]|lea rsi, [rsp + 0x48]|lea rdx, [rsp + 8]|call 0x15b0450|'
                 'mov rbx, qword ptr [rsp + 0x58]|mov rax, rbx|neg rax|jo 0x1502ad5')
        self.seq(0x1502ad5, 'call 0x14cca10|jmp 0x1502ab4')
        self.seq(0x1502ab4, 'add rsp, 0xd8|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        self.reloc(0x64e0a18, 0x15028f0)
        self.reloc(0x64dfc18, 0x14566a0)
        self.seq(0x4468379, 'call @0x64e0a18|test rax, rax|jne 0x446887c')
        self.seq(0x446887c, 'mov qword ptr [rsp + 8], rax|lea rdi, @0x7d3212|lea rcx, @0x648c5d8|'
                 'lea r8, @0x648b8c0|lea rdx, [rsp + 8]|mov esi, 0x2b|call @0x64df6a0')
        self.bytes_at(0x7d3212, b'called \x60Result::unwrap()\x60 on an \x60Err\x60 value')
        self.table(0x648c5d8, 8, 8, {24: 0x1457040})
        self.seq(0x1457040, 'mov rdi, qword ptr [rdi]|jmp @0x64dfc18')
        self.seq(0x14566b1, 'mov r14, rsi|mov r15, rdi|mov rax, qword ptr [rdi]|call qword ptr [rax + 8]|'
                 'mov r12, rax|mov r13, rdx|mov qword ptr [rsp + 0x78], rax|mov qword ptr [rsp + 0x80], rdx|'
                 'test byte ptr [r14 + 0x12], 0x80|jne 0x145684a|lea rax, [rsp + 0x78]|'
                 'mov qword ptr [rsp + 0x30], rax|lea rax, @0x1455e50|mov qword ptr [rsp + 0x38], rax|'
                 'mov rdi, qword ptr [r14]|mov rsi, qword ptr [r14 + 8]|lea rdx, @0x43b857|'
                 'lea rcx, [rsp + 0x30]|call @0x64df6f0|mov bl, 1|test al, al|jne 0x1456a2a|'
                 'mov rdi, r12|call qword ptr [r13 + 0x30]|test rax, rax|je 0x1456887')
        self.seq(0x145684a, 'mov rax, qword ptr [r13 + 0x18]|mov rdi, r12|mov rsi, r14|add rsp, 0xa8|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|jmp rax')
        require(self.flow(0x14566a0).pred[0x145684a] == {0x14566d5}, 'alternate Debug branch')
        self.path('unwrap', 0x4468379, 0x15028f0, 0x1502a51, 0x1502ad5, 0x14cca10, 0x14cbe80,
                  0x446887c, 0x44688a0, 0x1680c30, 0x1687260, 0x648c5d8, 0x1457040, 0x14566a0,
                  0x63fa258, 0x14cb630, 0x63f99c0, 0x14566d5, 0x1456704, 0x1455e50, 0x5c66f50,
                  programs=['0x4304a5', '0x43b857'], bypassed='0x145684a',
                  condition='sentinel result, allocation succeeds, panic reaches argument 1')
        self.reloc(0x64e9540, 0x38c40f0)
        self.reloc(0x64dfc28, 0x1457050)
        self.seq(0x38c4109, 'mov qword ptr [rsp + 0x50], rdi')
        self.seq(0x38c49a3, 'mov byte ptr [rsp + 0x118], 0|mov rdi, rsp|lea rsi, [rsp + 0x118]|'
                 'mov qword ptr [rsp + 0x100], rdx|call 0x15b0450|mov r12, qword ptr [rsp]|'
                 'movabs rax, 0x8000000000000000|cmp r12, rax|jne 0x38c49e0|call 0x14cca10|'
                 'mov r13, rax|jmp 0x38c4a44')
        self.seq(0x38c4a44, 'mov r12, qword ptr [rsp + 0x180]|mov rax, qword ptr [rsp + 0x50]|'
                 'mov qword ptr [rax + 8], r13|movabs rcx, 0x8000000000000000|mov qword ptr [rax], rcx')
        self.seq(0x38c4c95, 'mov rax, qword ptr [rsp + 0x50]|add rsp, 0x298|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        for pc in (0x38c4a4c, 0x38c4c95):
            require(self.flow(0x38c40f0).spills(pc, 0x50) == ([0x38c4109], []), 'tar result pointer')
        self.seq(0x4d98ca1, 'lea rdi, [rsp + 0x58]|mov rsi, rbx|mov edx, eax|call @0x64e9540|'
                 'xor eax, eax|cmp rax, qword ptr [rsp + 0x58]|jno 0x4d98df6|'
                 'mov rax, qword ptr [rsp + 0x60]|mov qword ptr [rsp + 0x20], rax|mov qword ptr [rsp], 0|'
                 'mov dword ptr [rsp + 0x10], 0|mov word ptr [rsp + 0x14], 0|mov byte ptr [rsp + 0x10], 1|'
                 'lea rax, [rsp + 0x20]|mov qword ptr [rsp + 0x28], rax|mov rax, @0x64dfc28|'
                 'mov qword ptr [rsp + 0x30], rax|lea rax, @0x44bf1f|mov qword ptr [rsp + 0x48], rax|'
                 'lea rax, [rsp + 0x28]|mov qword ptr [rsp + 0x50], rax|lea rax, [rsp + 0x48]|'
                 'mov qword ptr [rsp + 0x38], rax|lea rax, @0x582a220|mov qword ptr [rsp + 0x40], rax|'
                 'lea rsi, @0x43b857|lea rcx, @0x649c468|mov rdi, rsp|lea rdx, [rsp + 0x38]|call @0x64e0b18')
        self.bound(0x582a220, 0x64b0ec0, 0x1688720)
        self.seq(0x1457050, 'mov rdi, qword ptr [rdi]|jmp 0x1456ae0')
        self.seq(0x1456aee, 'mov r12, rsi|mov r15, rdi|mov rax, qword ptr [rdi]|call qword ptr [rax + 8]|'
                 'mov qword ptr [rsp + 0x18], rax|mov qword ptr [rsp + 0x20], rdx|lea r13, [rsp + 0x18]|'
                 'mov qword ptr [rsp], r13|lea rax, @0x1455e50|mov qword ptr [rsp + 8], rax|'
                 'mov rbx, qword ptr [r12]|mov r14, qword ptr [r12 + 8]|lea rdx, @0x43b857|mov rcx, rsp|'
                 'mov rdi, rbx|mov rsi, r14|call @0x64df6f0|mov ecx, eax|mov al, 1|test cl, cl|'
                 'jne 0x1456b4a|test byte ptr [r12 + 0x12], 0x80|jne 0x1456b59|xor eax, eax')
        self.path('tar', 0x4d98cab, 0x38c40f0, 0x38c49be, 0x38c49d6, 0x14cca10, 0x14cbe80,
                  0x38c4a51, 0x4d98cbe, 0x4d98d3c, 0x582a220, 0x1688720, 0x1457050, 0x1456ae0,
                  0x63fa258, 0x14cb630, 0x63f99c0, 0x1456b32, 0x1455e50, 0x5c66f50,
                  programs=['0x43b857', '0x43b857', '0x44bf1f', '0x43b857'], table='0x64b0ec0',
                  condition='sentinel result and successful cleanup, logger reaches bounded callback')
        self.assign(0x14ca700, 0x14ca717, 'unwrap', [],
                    'default panic argument 1 bypasses Error Debug +24, selects Display +32')
        self.assign(0x5c66f50, 0x5c66f67, 'zip', [STRING, LIMIT, *PANIC],
                    'zip diagnostic reaches argument 1, tar logger invokes wrapper, or unwrap panic renders',
                    targets_by_path={'zip': [hex(STRING)], 'tar': [hex(LIMIT)], 'unwrap': list(map(hex, PANIC))})

    def switch_flow(self, start, base, targets):
        """Add a bounded .rodata view only for this local CFG and validate every target."""
        data = struct.pack('<' + 'i'*len(targets), *(pc-base for pc in targets))
        self.bytes_at(base, data)
        self.b.tables.append(dict(id=hex(base), address=base, size=len(data)))
        try:
            return old.Flow(self.b, start)
        finally:
            self.b.tables.pop()

    def number_pad(self):
        self.reloc(0x64e95c8, 0x5c449c0)
        self.reloc(0x64dfa00, 0x167e9d0)
        self.reloc(0x64df770, 0x1680bd0)
        self.table(0x648c4f0, 24, 8, {24: 0x43cd070, 32: 0x43ccf60})
        self.seq(0x449202c, 'movzx eax, byte ptr [r15]|mov rdi, r12|mov r12, qword ptr [rbx + 8]|'
                 'mov rbp, qword ptr [rbx + 0x10]|lea rcx, @0x7cf594|movsxd rax, dword ptr [rcx + rax*4]|'
                 'add rax, rcx|jmp rax')
        f = self.switch_flow(0x4491d50, 0x7cf594,
                             [0x449204b, 0x44921bd, 0x4491eb1, 0x4492189, 0x44920b5, 0x449222c, 0x4492256])
        self.seq(0x4492a60, 'mov qword ptr [rsp + 0xa0], 0|mov qword ptr [rsp + 0xa8], 1|'
                 'mov qword ptr [rsp + 0xb0], 0|mov qword ptr [rsp + 0x170], 0x60000020|'
                 'lea rax, [rsp + 0xa0]|mov qword ptr [rsp + 0x160], rax|lea rax, @0x648c4f0|'
                 'mov qword ptr [rsp + 0x168], rax|lea rdi, [rsp + 0x150]|lea rsi, [rsp + 0x160]|'
                 'call @0x64e95c8|test al, al|jne 0x4492e18')
        require(f.spills(0x4492abf, 0x168) == ([0x4492aa7], []) and
                f.spills(0x4492abf, 0x170) == ([0x4492a84], []) and
                f.definitions(0x4492abf, 'rsi') == ([(0x4492ab7, 'rsi')], [], []) and
                f.pred[0x4492e18] == {0x4492e12, 0x4492ac7}, 'decimal Formatter and guard')
        self.seq(0x4492e12, 'call @0x64df770')
        self.seq(0x1680bf3, 'lea rdi, @0x43b857|lea rsi, [rbp - 0x20]|call @0x64df6b8')
        self.seq(0x5c449d1, 'mov rbx, rsi|mov r14, rdi')
        self.seq(0x5c44ab4, 'mov rdi, rbx|xor ecx, ecx|mov r8, r12|mov r9, rbp|call @0x64dfa00|'
                 'test r15, r15|je 0x5c44afe|mov rdi, r12|mov rsi, r15|xor edx, edx|mov ebx, eax|'
                 'call @0x64df4a0|mov eax, ebx|jmp 0x5c44afe')
        self.seq(0x5c44af0, 'mov rdi, rbx|xor ecx, ecx|mov r8, r15|call @0x64dfa00|add rsp, 0x98|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        for pc in (0x5c44abf, 0x5c44af8):
            self.origins(pc, 'rdi', (0, 'rsi'))
        g = self.flow(0x5c449c0)
        require(g.pred[0x5c44afe] == {0x5c44ac8, 0x5c44af8, 0x5c44adc} and
                [i.address for i in g.code if i.mnemonic == 'ret'] == [0x5c44b0f], 'decimal return paths')
        # Flags and width come from one qword. Width is zero, so unsigned jb cannot branch.
        require(0x60000020 & 0x00a00000 == 0 and 0x60000020 >> 32 == 0, 'sign, alternate, width')
        self.seq(0x167e9e1, 'mov r14, r9|mov qword ptr [rbp - 0x48], r8|mov r13, rcx|mov r12, rdi|'
                 'mov r15d, dword ptr [rdi + 0x10]|mov eax, r15d|and eax, 0x200000|mov ecx, 0x110000|'
                 'mov edi, 0x2b|cmove edi, ecx|shr eax, 0x15|test esi, esi|mov r8d, 0x2d|cmovne r8d, edi|'
                 'mov ebx, 1|cmovne rbx, rax|add rbx, r9|test r15d, 0x800000|mov qword ptr [rbp - 0x50], r13|'
                 'jne 0x167ea88|xor esi, esi|movzx r13d, word ptr [r12 + 0x14]|cmp rbx, r13|jb 0x167ed2f|'
                 'mov rbx, qword ptr [r12]|mov r15, qword ptr [r12 + 8]|mov rcx, rsi|mov rdi, rbx|'
                 'mov rsi, r15|mov edx, r8d|mov r8, qword ptr [rbp - 0x50]|call 0x1686260|'
                 'mov ecx, eax|mov al, 1|test cl, cl|jne 0x167eeb2|mov rax, qword ptr [r15 + 0x18]|'
                 'mov rdi, rbx|mov rsi, qword ptr [rbp - 0x48]|mov rdx, r14|add rsp, 0x48|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|jmp rax')
        self.seq(0x168626b, 'mov rbx, r8|mov r14, rcx|mov r15, rsi|cmp edx, 0x110000|je 0x1686290|'
                 'mov r12, rdi|mov esi, edx|call qword ptr [r15 + 0x20]|mov rdi, r12|mov ecx, eax|'
                 'mov al, 1|test cl, cl|jne 0x16862ab|test r14, r14|je 0x16862a9')
        self.seq(0x16862a9, 'xor eax, eax|pop rbx|pop r12|pop r14|pop r15|pop rbp|ret')
        self.seq(0x43cd05a, 'add r14, rbx|mov qword ptr [rdi + 0x10], r14|xor eax, eax|'
                 'add rsp, 8|pop rbx|pop r14|pop r15|pop rbp|ret')
        char = self.flow(0x43ccf60)
        require([i.address for i in char.code if i.mnemonic == 'ret'] == [0x43cd06d] and
                all(i.operands[0].type == old.cs.CS_OP_IMM and i.operands[0].imm in char.ins
                    for i in char.code if i.group(old.cs.CS_GRP_JUMP)), 'character writer has no tail')
        self.linear(0x43ccf60, 0x43cd05a, 0x43cd06d)
        return dict(writer_table='0x648c4f0', write_char='0x43ccf60', pad='0x167e9d0',
                    additional_condition='valid template discriminant 0..6, panic calls do not return')

    def float_pad(self, pc):
        self.reloc(0x64e0a78, 0x1688740)
        self.seq(pc-0x24, 'mov rax, @0x64e0a78|mov qword ptr [rsp + 0x18], rax|lea rsi, @0x64b80b8|'
                 'lea rdx, @0x43b857|lea rdi, [rsp + 0x30]|lea rcx, [rsp + 0x10]|call @0x64df6f0')
        require(self.flow(self.body(pc)).spills(pc, 24) == ([pc-0x1d], []), 'float callback')
        self.seq(0x1688740, 'mov rax, rsi|movsd xmm0, qword ptr [rdi]|mov esi, dword ptr [rsi + 0x10]|'
                 'test esi, 0x10000000|jne 0x1688762|shr esi, 0x15|and esi, 1|mov rdi, rax|'
                 'xor edx, edx|jmp 0x167c040')
        require(0x60000020 & 0x10000000 == 0, 'default float precision')
        self.seq(0x167c095, 'movabs rbx, 0x7ff0000000000000|mov r14, rax|and r14, rbx|xor r15d, r15d|'
                 'test r11, r11|sete r15b|mov r11d, r15d|xor r11b, 3|test r14, r14|movzx r11d, r11b|'
                 'mov r12d, 4|cmove r12d, r11d|cmp r14, rbx|cmove r12d, r15d|movzx r11d, r12b|'
                 'lea rbx, @0x46d6a4|movsxd r11, dword ptr [rbx + r11*4]|add r11, rbx|jmp r11')
        # Exponent is maximal, zero or neither. SETE for fraction gives only zero or one.
        indices = {z if m == 2 else z ^ 3 if m == 0 else 4 for m in range(3) for z in (0, 1)}
        require(indices == set(range(5)), 'five float switch cells')
        f = self.switch_flow(0x167c040, 0x46d6a4, [0x167c0e3, 0x167c136, 0x167c11a, 0x167c11f, 0x167c0e8])
        require(f.definitions(0x167c349, 'rdi') == ([(0, 'rdi')], [0x167c1f5, 0x167c2ec], []) and
                [i.address for i in f.code if i.mnemonic == 'ret'] == [0x167c35d] and
                f.definitions(0x167c35d, 'rax')[0] == [(0x167c349, 'rax')], 'float formatting return')
        self.seq(0x167c345, 'lea rsi, [rbp - 0x40]|call 0x167eed0|add rsp, 0xc0|'
                 'pop rbx|pop r12|pop r14|pop r15|pop rbp|ret')
        self.seq(0x167eee1, 'mov rdx, rsi|mov rbx, rdi|movzx r9d, word ptr [rdi + 0x14]|'
                 'test r9w, r9w|je 0x167ef9d')
        self.seq(0x167ef9d, 'mov rdi, qword ptr [rbx]|mov rsi, qword ptr [rbx + 8]|add rsp, 0x48|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|jmp 0x167f130')
        a = 0x167f130
        g = self.flow(a)
        self.seq(0x167f141, 'mov r15, rdx|mov rbx, rsi|mov r14, rdi')
        self.seq(0x167f159, 'call qword ptr [rbx + 0x18]|mov ecx, eax|mov al, 1|test cl, cl|jne 0x167f3b5')
        self.seq(0x167f197, 'call qword ptr [rbx + 0x18]|test al, al|jne 0x167f3af')
        self.seq(0x167f21b, 'mov r15, rbx|mov rbx, qword ptr [rbx + 0x18]')
        self.seq(0x167f23f, 'call rbx|test al, al|jne 0x167f3af')
        self.seq(0x167f26d, 'call qword ptr [rbx + 0x18]|test al, al|je 0x167f1a2|jmp 0x167f3af')
        self.seq(0x167f286, 'mov r15, rbx|mov rbx, qword ptr [rbx + 0x18]')
        self.seq(0x167f29a, 'call rbx|test al, al|mov rbx, r15|mov r15, qword ptr [rbp - 0x38]|'
                 'je 0x167f1a2|jmp 0x167f3af')
        self.seq(0x167f3af, 'mov al, 1|jmp 0x167f3b5|xor eax, eax|add rsp, 0x18|'
                 'pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
        jumps = [(0x167f159, 0x167f162), (0x167f197, 0x167f19c), (0x167f23f, 0x167f243),
                 (0x167f26d, 0x167f278), (0x167f29a, 0x167f2ab)]
        require([i.address for i in g.code if i.mnemonic == 'call'] == [t for t, _ in jumps] and
                [i.address for i in g.code if i.mnemonic == 'ret'] == [0x167f3c3] and
                g.pred[0x167f3af] == {e for _, e in jumps[1:]} and
                g.pred[0x167f3b5] == {0x167f162, 0x167f3b1, 0x167f3b3}, 'all formatter error guards')
        for t, e in jumps:
            self.linear(a, t, e)
            self.origins(t, 'rdi', (0, 'rdi'))
        self.linear(a, 0x167f3b5, 0x167f3c3)
        for t in (0x167f159, 0x167f197, 0x167f26d, 0x167f21e, 0x167f289):
            self.origins(t, 'rbx', (0, 'rsi'))
        self.origins(0x167f23f, 'rbx', (0x167f21e, 'rbx'))
        require(g.definitions(0x167f29a, 'rbx') == ([(0x167f21e, 'rbx'), (0x167f289, 'rbx')], [], []),
                'zero chunk writer')
        return dict(writer_table='0x64b80b8', callback='0x1688740', program='0x43b857',
                    zero_width='0x167ef9d', writes=[hex(t) for t, _ in jumps])


CENSUS = 'a96079487cd471c603ea4ed01540b5cb5a9617445a24c7f0f0df51aae1f73189'


def census_check(hits, slots, raw):
    digest = sha256(json.dumps([hits, slots, raw], separators=(',', ':')).encode()).hexdigest()
    require(digest == CENSUS and not raw, 'reference census')


def controls(b, refs, hits, slots, raw):
    """Change decoded evidence in memory. A changed observation must fail its own predicate."""
    # Wrong method, opcode or literal. No target modification, execution or binary patching.
    cases = [
        ('default', 'slot', 0x63f3d68, (8, LIMIT)),
        ('default', 'slot', 0x64c3110, (8, STRING)),
        ('default', 'slot', 0x64c2ed8, (8, PANIC[0])),
        ('default', 'slot', 0x64338a0, (8, STRING)),
        ('default', 'op', 0x16805a8, 'mov qword ptr [rbp - 0x38], 0x60800020'),
        ('default', 'op', 0x1680666, 'call qword ptr [rbx + rax]'),
        ('default', 'program', 0x435937, b'\xc0\0'),
        ('checkpoint', 'op', 0x25d4123, 'jne 0x25d47a2'),
        ('retries', 'literal', 0x46eadc, b'{'),
        ('messages', 'literal', 0x944260, bytes(36)),
        ('messages', 'slot', 0x64e0a48, (8, 0x5c3ee30)),
        ('expected_i32', 'slot', 0x640bed8, (8, 0x1696970)),
        ('panic_thunk', 'op', 0x1687267, 'mov rcx, qword ptr [rcx + 0x20]'),
        ('errors', 'op', 0x167fa81, 'mov r13, rcx'),
        ('errors', 'op', 0x44288e1, 'lea rax, @0x1688740'),
        ('errors', 'slot', 0x6408c00, (8, LIMIT)),
        ('number_pad', 'op', 0x43cd061, 'mov eax, 1'),
        ('number_pad', 'slot', 0x648c510, (8, 0x43cd070)),
        ('errors', 'op', 0x167f2a5, 'jne 0x167f1a2'),
        ('errors', 'literal', 0x46d6a4, bytes(20)),
        ('warnings', 'op', 0x2600127, 'lea rax, @0x22f52b0'),
        ('books', 'slot', 0x6433218, (8, 0x241f5f0)),
        ('books', 'slot', 0x64b6bd8, (8, 0x2337730)),
        ('books', 'op', 0x167da05, 'mov rax, qword ptr [rbp - 0x40]'),
        ('sets', 'op', 0x233781b, 'mov byte ptr [rsp + 9], 1'),
        ('sets', 'op', 0x25f84b2, 'test byte ptr [r14 + 0x12], 1'),
        ('sets', 'op', 0x25f85e8, 'je 0x25f85c0'),
        ('sets', 'op', 0x22f5334, 'je 0x22f540b'),
        ('shlex', 'op', 0x5c6748e, 'dec rax'),
        ('shlex', 'slot', 0x63f99e0, (8, 0x14ca700)),
        ('shlex', 'op', 0x14566d5, 'je 0x145684a'),
        ('shlex', 'op', 0x1455e57, 'mov rcx, qword ptr [rcx + 0x18]'),
        ('shlex', 'op', 0x4d98cb8, 'jo 0x4d98df6'),
    ]
    for name, kind, addr, replacement in cases:
        test = Proof(b, refs, {(kind, addr): replacement})
        try:
            getattr(test, name)()
        except ValueError as rejected:
            require(hex(addr) in str(rejected), 'unrelated failure in control')
            print(f'REJECT {name}/{kind}', rejected)
        else:
            raise ValueError(f'control accepted {name}/{kind} {addr:#x}')
    try:
        census_check(hits[:-1], slots, raw)
    except ValueError as rejected:
        require(str(rejected) == 'reference census', 'unrelated census failure')
        print('REJECT removed reference', rejected)
    else:
        raise ValueError('missing reference accepted')
    print('PASS', len(cases)+1, 'negative controls')


def keyed(mapping):
    return {hex(k): v for k, v in sorted(mapping.items())}


def main():
    require(SCOPE['target_sha256'] == NODE == old.u.SHA256, 'target identity')
    require(len(ROWS) == 43 and len(STARTS) == 20, 'dependency site scope')
    b = old.Binary(json.loads((FP / 'inputs.json').read_bytes()))
    print('PASS Linux x86-64 #115', NODE)
    print('Python', sys.version.split()[0], 'Capstone', old.cs.__version__,
          'census', 'scalar' if old.census.np is None else 'NumPy')
    hits, slots, raw, stats = old.census.scan(b, STARTS | MORE)
    census_check(hits, slots, raw)
    print('PASS query addresses', len(STARTS | MORE), 'code refs', len(hits),
          'relocation slots', len(slots), 'unowned candidates', len(raw))
    refs = defaultdict(list)
    for dest, start, pc, mnemonic in hits:
        refs[dest].append((start, pc, mnemonic))
    q = Proof(b, refs)
    scope = {int(s, 16): (e, h) for s, e, _, _, h in SCOPE['functions']}
    for a in sorted(STARTS):
        q.code(a)
        _, last, size, digest = q.fdes[a]
        require(scope[a] == (last, digest) and size > 0, 'dependency FDE range and body')
    for run in (q.default, q.checkpoint, q.retries, q.messages, q.expected_i32, q.panic_thunk,
                q.errors, q.warnings, q.books, q.sets, q.shlex):
        run()
        print('PASS', run.__name__, 'cumulative instruction checks', len(q.ins), 'sites', len(q.outputs))
    require(set(q.outputs) == set(ROWS), 'exact prior site set')
    rows = [q.outputs[k] for k in sorted(q.outputs)]
    for r in rows:
        require(all(q.paths[key] for key in r['paths']), 'missing path')
        require(set(r['targets']) <= set(map(hex, WRITERS.values())), 'writer target')
    totals = dict(Counter(r['classification'] for r in rows))
    require(totals == {'writer': 20, 'conditional': 6, 'excluded': 17}, 'selected producer split')
    print('PASS classification', totals, 'global bindings open', len(rows))
    print('PASS', len(q.fdes), 'FDEs,', len(q.relocations), 'relocations,', len(q.progs), 'programs')
    controls(b, refs, hits, slots, raw)
    result = dict(target_sha256=NODE, sites=rows, summary=dict(**totals, global_open=len(rows)),
                  census=dict(targets=list(map(hex, sorted(STARTS | MORE))), sha256=CENSUS, sections=stats,
                              code=[[hex(d), hex(s), hex(pc), k] for d, s, pc, k in hits],
                              relocations=[[hex(d), hex(s), k] for d, s, k in slots], unowned=raw),
                  paths=q.paths, writer_methods=keyed({a: hex(v) for a, v in WRITERS.items()}),
                  programs=q.progs, fdes=keyed(q.fdes), instructions=keyed(q.ins),
                  relocations=keyed(q.relocations), literals=keyed(q.literals),
                  inputs={str(p.relative_to(ROOT)): h for p, h in PINS.items()})
    blob = (json.dumps(result, sort_keys=True, indent=2) + '\n').encode()
    if opts.save:
        opts.save.write_bytes(blob)
        print('EXPORTED', len(blob), 'bytes', sha256(blob).hexdigest())
    else:
        require(blob == (HERE / 'records.json').read_bytes(), 'saved record mismatch')
        print('PASS records.json', len(blob), 'bytes', sha256(blob).hexdigest())


if __name__ == '__main__':
    main()

