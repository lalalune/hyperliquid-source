#!/usr/bin/env python3
"""RE-010 #3924. Order and cancel item replies of the node #115 router.

Re-derives the claims of README.md from the pinned ELF: the success converter
arms for reply tags 0 and 1 (0x36aec00), their item converters (0x3d72170 ->
0x420ca80 and 0x3d72990 -> 0x3d3a360), and the serde_json writers that render
a reply in its JSON form: envelope 0x59227c0, FActionSuccess 0x4d8e0a0, order
statuses 0x51899c0 and cancel statuses 0x51837d0. The filled and resting
order items, their quantity text helper 0x44a61d0, the token, spot,
validatorVote, createVault, createSubAccount, governanceProposal and
twapCancel data and the writer's buffer growth are emulated too. The ELF
is read as data and the JSON writer is interpreted by tools/x86_115.py; the
binary is not run.

    python3 research/work-items/RE-010-node115-order-cancel-replies/verify.py
    python3 research/work-items/RE-010-node115-order-cancel-replies/verify.py --write

The default mode compares wire.tsv, json-vectors.tsv and quantity-vectors.tsv
with the derived tables and then requires every corruption control to fail
validation. MIT.
"""
import argparse
import collections
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import x86_115 as X  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
FDES = {  # role -> (FDE start, exclusive end)
    'success_converter': (0x36aec00, 0x36aef61),
    'order_map': (0x3d72170, 0x3d72352),
    'order_item': (0x420ca80, 0x420cb9f),
    'cancel_map': (0x3d72990, 0x3d72a98),
    'cancel_extend': (0x3d3a360, 0x3d3a4f4),
    'envelope_json': (0x59227c0, 0x5922998),
    'response_field': (0x5086930, 0x5086ab0),
    'success_json': (0x4d8e0a0, 0x4d8eac8),
    'order_data': (0x5086350, 0x50864d0),
    'order_statuses': (0x518a360, 0x518a436),
    'order_field': (0x5094fe0, 0x5095268),
    'order_status': (0x51899c0, 0x518a130),
    'cancel_data': (0x5088bf0, 0x5088d70),
    'cancel_statuses': (0x518a710, 0x518a7e6),
    'cancel_field': (0x507b950, 0x507bbd8),
    'cancel_status': (0x51837d0, 0x5183a3b),
    'quantity_field': (0x507efc0, 0x507f140),
    'quantity_value': (0x57cdcf0, 0x57cddd3),
    'quantity_text': (0x44a61d0, 0x44a6312),
    'float_display': (0x1688740, 0x1688774),
    'oid_field': (0x5077210, 0x50773fc),
    'cloid_field': (0x507edc0, 0x507efc0),
    'cloid_key': (0x5241910, 0x5241943),
    'filled_end': (0x5241950, 0x52419f9),
    'reserve': (0x5963a10, 0x5963a9e),
    'finish_grow': (0x5963650, 0x5963739),
    'u64_data': (0x5079ee0, 0x507a0c6),
    'vote_data': (0x5079cc0, 0x5079ed7),
    'address_data': (0x506d150, 0x506d2f2),
    'proposal_data': (0x5073b20, 0x5073cce),
    'twap_cancel_data': (0x5098c90, 0x5098e10),
}
SUCCESS_TABLE = 0x799db0
COPY2 = 0x46de430  # second error reply converter copy, RE-010-node115-action-error-replies
ORDER_ERROR_DROP, CANCEL_ERROR_DROP = 0x42320d0, 0x3d57b80
STRING_FIELD = 0x509a4c0
SUCCESS_JSON_TABLE, ORDER_STATUS_TABLE = 0x914de4, 0x91d23c
RECORD0, RECORD_STRIDE = 0x649c4f8, 0x28
RECORDS = (0x649c000, 0x649d000)
ENVELOPE_RECORDS = {0x64b6678: ('FSignedActionResult', 'ok', 0),
                    0x64b66a0: ('FSignedActionResult', 'err', 1)}
LABELS = ('order', 'cancel', 'createVault', 'liquidation', 'twapOrder', 'twapCancel', 'trailingStop',
          'createSubAccount', 'token', 'spot', 'validatorVote', 'governanceProposal', 'setGlobal',
          'delayed', 'default')
ORDER_LABELS = ('filled', 'resting', 'waitingForFill', 'waitingForTrigger', 'error')
NAMES = (0x91f270, 0x91f310)  # order status literals
KEYS = {0x45a144: b'type', 0x45a158: b'data', 0x93807d: b'status', 0x459540: b'response',
        0x459590: b'statuses', 0x91f277: b'error', 0x91f27c: b'success'}
ITEM_KEYS = {0x91f2d1: b'filled', 0x91f2e3: b'resting', 0x91f2d7: b'totalSz', 0x91f2de: b'avgPx',
             0x91e438: b'oid', 0x91e452: b'cloid'}
# Format template of the quantity helper: one argument with flags 0x70000020
# (fill ' ', unknown alignment, precision set) and precision 10, then the end.
TEMPLATE, TEMPLATE_BYTES = 0x459898, bytes.fromhex('c5200000700a0000')
CALL_SLOTS = {  # GOT slot -> RELATIVE target, as the calls below use them
    0x64e5bd8: 0x44a61d0,  # 0x57cdcf0 -> quantity helper
    0x64df6e8: 0x141e3a0,  # 0x44a61d0 -> format the template into a String
    0x64e0a78: 0x1688740,  # argument formatter stored next to the f64 (Display)
}
# Allocator slots. The roles are inferred from finish_grow 0x5963650 (alloc
# when the old capacity is 0, realloc otherwise, the x variants for alignment
# above 16) and from the String drops, which pass (pointer, capacity, 0).
ALLOCATOR = {
    0x64df480: (0x6355830, 'malloc'),
    0x64df588: (0x635a7a0, 'realloc'),
    0x64df4a0: (0x635de30, 'sdallocx'),
    0x64df590: (0x63577f0, 'mallocx'),
    0x64df580: (0x635a790, 'rallocx'),
    0x64df498: (0x141e264, 'alloc_error'),
}
SERVED = ('malloc', 'realloc', 'sdallocx')
LIBC = (b'memcpy', b'memmove', b'memset')
CONVERTER_ARM = ['lea rax, [rdi + 8]', 'mov byte ptr [rsp + 8], dl', 'mov rcx, qword ptr [rsi + 8]',
                 'imul rdx, qword ptr [rsi + 0x18], 0x70', 'mov rsi, qword ptr [rsi + 0x10]', 'add rdx, rsi',
                 'mov qword ptr [rsp + 0x20], rsi', 'mov qword ptr [rsp + 0x28], rsi',
                 'mov qword ptr [rsp + 0x30], rcx', 'mov qword ptr [rsp + 0x38], rdx', 'lea rcx, [rsp + 8]',
                 'mov qword ptr [rsp + 0x40], rcx', 'lea rsi, [rsp + 0x20]', 'mov r14, rdi', 'mov rdi, rax']


class Fail(Exception):
    pass


def need(value, why):
    if not value:
        raise Fail(why)


class Elf:
    def __init__(self, data, base=None):
        self.data = data
        if base is None:
            self.all = sections(data)
            _, rows, _ = fde_extents(data)
            self.fde = {r['start']: r['end'] for r in rows if r['section'] == '.text'}
        else:
            # Controls never touch section headers or .eh_frame; reuse them.
            self.all, self.fde = base.all, base.fde
        self.secs = [s for s in self.all if s['type'] != 8 and s['address'] and s['size']]
        self.rel = {}
        rela = [s for s in self.all if s['name'] == '.rela.dyn'][0]
        for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            if info & 0xffffffff == 8:
                self.rel[slot] = addend

    def off(self, va):
        for s in self.secs:
            if s['address'] <= va < s['address'] + s['size']:
                return va - s['address'] + s['offset']
        raise Fail('unmapped %#x' % va)

    def read(self, va, n):
        o = self.off(va)
        return self.data[o:o + n]

    def i32s(self, va, n):
        return struct.unpack('<%di' % n, self.read(va, 4 * n))


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
RIP = re.compile(r'\[rip [+-] 0x[0-9a-f]+\]')


def sweep(elf, start, end):
    """Linear decode of one complete FDE body; text with absolute targets."""
    rows, at = [], start
    for ins in MD.disasm(elf.read(start, end - start), start):
        need(ins.address == at, 'decode gap at %#x' % at)
        at += ins.size
        target = None
        text = '%s %s' % (ins.mnemonic, ins.op_str)
        if any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands):
            target = ins.address + ins.size + ins.disp
            text = RIP.sub('[%#x]' % target, text)
        elif ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
            op = ins.operands[0]
            if op.type == x86.X86_OP_IMM:
                target = op.imm
                rel = target - start
                text = '%s %s' % (ins.mnemonic, ('+%#x' % rel) if 0 <= rel < end - start else '%#x' % target)
        rows.append(dict(va=ins.address, size=ins.size, text=text.strip(), target=target))
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return rows


def body(elf, role):
    start, end = FDES[role]
    need(elf.fde.get(start) == end, 'FDE of %s is not %#x..%#x' % (role, start, end))
    return sweep(elf, start, end)


def texts(rows):
    return [r['text'] for r in rows]


def index(rows, va):
    for k, r in enumerate(rows):
        if r['va'] == va:
            return k
    raise Fail('no instruction starts at %#x' % va)


def run(rows, va, expected, why):
    k = index(rows, va)
    need(texts(rows[k:k + len(expected)]) == expected, why)


def find(rows, expected):
    t = texts(rows)
    for k in range(len(t) - len(expected) + 1):
        if t[k:k + len(expected)] == expected:
            return k
    return None


def block(rows, va):
    """Instructions from va through the first unconditional jmp or ret."""
    out = []
    for r in rows[index(rows, va):]:
        out.append(r)
        if r['text'].startswith('jmp ') or r['text'] == 'ret':
            break
    return out


def record(elf, va):
    """serde's AdjacentlyTaggedEnumVariant: enum name, variant name, index."""
    enum_ptr, name_ptr = elf.rel.get(va), elf.rel.get(va + 16)
    need(enum_ptr is not None and name_ptr is not None, 'record %#x lacks relocated names' % va)
    enum_len, name_len = struct.unpack('<Q', elf.read(va + 8, 8))[0], struct.unpack('<Q', elf.read(va + 24, 8))[0]
    need(enum_len < 64 and name_len < 64, 'record %#x lengths' % va)
    variant = struct.unpack('<I', elf.read(va + 32, 4))[0]
    return elf.read(enum_ptr, enum_len).decode(), elf.read(name_ptr, name_len).decode(), variant


def check_converters(elf, facts):
    start = FDES['success_converter'][0]
    rows = body(elf, 'success_converter')
    arms = [SUCCESS_TABLE + v - start for v in elf.i32s(SUCCESS_TABLE, 2)]
    need(arms == [0x18e, 0x120], 'success converter arms of tags 0 and 1 are %s' % [hex(a) for a in arms])
    for off, role in ((0x18e, 'order_map'), (0x120, 'cancel_map')):
        run(rows, start + off, CONVERTER_ARM + ['call %#x' % FDES[role][0]], 'success converter arm +%#x' % off)

    # Order items: 0x70-byte results in, 0x30-byte replies out.
    need((0x70 >> 4) == 7 and (7 * 0x9249249249249250) % 2 ** 64 == 0x30
         and (7 * 0x4924924924924928) % 2 ** 64 == 0x18 and (7 * 0x6db6db6db6db6db7) % 2 ** 64 == 1,
         'element size arithmetic')
    m = body(elf, 'order_map')
    item = FDES['order_item'][0]
    for seq in (['shr rbx, 4', 'movabs r12, 0x9249249249249250', 'imul r12, rbx'],
                ['movabs rax, 0x6db6db6db6db6db7', 'imul rbx, rax'],
                ['mov r15, qword ptr [r15 + 0x20]', 'xor r13d, r13d'],
                ['movzx esi, byte ptr [r15]', 'lea rdi, [rsp + 0x50]', 'mov rdx, r12', 'call %#x' % item,
                 'add rbp, 0x70'],
                ['inc r13', 'add r14, 0x30', 'cmp rbp, rbx']):
        need(find(m, seq) is not None, 'order map lacks %s' % seq)
    need(texts(m).count('call %#x' % item) == 1, 'order map item calls')
    i = body(elf, 'order_item')
    run(i, item + 0xb, [
        'cmp word ptr [rdx], 0x1a2', 'jne +0x60', 'movzx eax, byte ptr [rdx + 8]', 'movzx edi, al',
        'lea ecx, [rdi - 2]', 'cmp ecx, 2', 'jb +0xf6', 'lea rsi, [rdx + 9]', 'mov rcx, qword ptr [rdx + 0x20]',
        'test edi, edi', 'jne +0xdf', 'movzx edi, byte ptr [rsi + 0x10]', 'mov byte ptr [rbx + 0x11], dil',
        'movups xmm0, xmmword ptr [rsi]', 'movups xmmword ptr [rbx + 1], xmm0', 'mov qword ptr [rbx + 0x18], rcx',
        'mov rcx, qword ptr [rdx + 0x30]', 'movsd xmm0, qword ptr [rdx + 0x28]',
        'movsd qword ptr [rbx + 0x20], xmm0', 'mov edx, 0x28', 'jmp +0xf2'], 'order item success paths')
    loads = ['movaps xmm0, xmmword ptr [rdx + 0x60]', 'movaps xmmword ptr [rsp + 0x80], xmm0',
             'movaps xmm0, xmmword ptr [rdx + 0x50]', 'movaps xmmword ptr [rsp + 0x70], xmm0',
             'movaps xmm0, xmmword ptr [rdx + 0x40]', 'movaps xmmword ptr [rsp + 0x60], xmm0',
             'movaps xmm0, xmmword ptr [rdx]', 'movaps xmm1, xmmword ptr [rdx + 0x10]',
             'movaps xmm2, xmmword ptr [rdx + 0x20]', 'movaps xmm3, xmmword ptr [rdx + 0x30]',
             'movaps xmmword ptr [rsp + 0x50], xmm3', 'movaps xmmword ptr [rsp + 0x40], xmm2',
             'movaps xmmword ptr [rsp + 0x30], xmm1', 'movaps xmmword ptr [rsp + 0x20], xmm0']
    run(i, item + 0x60, loads + [
        'movzx edx, sil', 'lea rdi, [rsp + 8]', 'lea rsi, [rsp + 0x20]', 'call %#x' % COPY2,
        'mov rax, qword ptr [rsp + 0x18]', 'mov qword ptr [rbx + 0x18], rax', 'movups xmm0, xmmword ptr [rsp + 8]',
        'movups xmmword ptr [rbx + 8], xmm0', 'mov byte ptr [rbx], 4', 'lea rdi, [rsp + 0x20]',
        'call %#x' % ORDER_ERROR_DROP], 'order item error path')
    run(i, item + 0xdf, [
        'movzx edx, byte ptr [rsi + 0x10]', 'mov byte ptr [rbx + 0x11], dl', 'movups xmm0, xmmword ptr [rsi]',
        'movups xmmword ptr [rbx + 1], xmm0', 'mov edx, 0x18', 'mov qword ptr [rbx + rdx], rcx',
        'mov byte ptr [rbx], al', 'mov rax, rbx'], 'order item resting path and tag store')

    # Cancel items: 0x70-byte results in, 0x18-byte replies out.
    c = body(elf, 'cancel_map')
    extend = FDES['cancel_extend'][0]
    for seq in (['shr r12, 4', 'movabs r15, 0x4924924924924928', 'imul r15, r12'],
                ['movabs rcx, 0x6db6db6db6db6db7', 'imul r12, rcx'],
                ['mov rdx, qword ptr [r14 + 0x20]'],
                ['mov qword ptr [rsp + 0x38], rdx', 'lea rdi, [rsp + 0x40]', 'lea rsi, [rsp + 0x20]',
                 'call %#x' % extend]):
        need(find(c, seq) is not None, 'cancel map lacks %s' % seq)
    e = body(elf, 'cancel_extend')
    run(e, extend + 0x26, ['mov rcx, qword ptr [rsi + 0x18]', 'mov qword ptr [rsp + 0x18], rcx'], 'flag pointer')
    run(e, extend + 0x47, ['movabs rdx, 0x8000000000000000'], 'success niche')
    run(e, extend + 0x70, [
        'mov qword ptr [r14 - 8], rbx', 'movaps xmm0, xmmword ptr [rsp + 0x20]', 'movups xmmword ptr [r14], xmm0',
        'inc r13', 'add r14, 0x18', 'mov rax, r12', 'cmp r12, r8', 'je +0x139', 'movzx ecx, word ptr [rax]',
        'lea r12, [rax + 0x70]', 'mov qword ptr [rdi + 8], r12', 'mov rbx, rdx', 'cmp ecx, 0x1a2', 'je +0x70',
        'mov rdx, qword ptr [rsp + 0x18]', 'movzx edx, byte ptr [rdx]'], 'cancel item loop')
    run(e, extend + 0xef, [
        'lea rdi, [rsp + 0x38]', 'mov rsi, rbp', 'call %#x' % COPY2, 'mov rbx, qword ptr [rsp + 0x38]',
        'lea rax, [rsp + 0x40]', 'movups xmm0, xmmword ptr [rax]', 'movaps xmmword ptr [rsp + 0x20], xmm0',
        'mov r15, rbp', 'mov rdi, rbp', 'call %#x' % CANCEL_ERROR_DROP], 'cancel item error path')
    facts['item_bytes'] = dict(order=0x30, cancel=0x18, result=0x70)


def check_json(elf, facts):
    for va, text in KEYS.items():
        need(elf.read(va, len(text)) == text, 'literal at %#x' % va)
    env = FDES['envelope_json'][0]
    rows = body(elf, 'envelope_json')
    run(rows, env + 0xc, ['cmp byte ptr [rdi], 0xf', 'jne +0x99'], 'envelope splits on tag 15')
    err, ok = rows[index(rows, env + 0x15):index(rows, env + 0x99)], rows[index(rows, env + 0x99):]
    status = ['lea rsi, [0x93807d]', 'lea rcx, [%#x]', 'lea rdi, [rsp + 8]', 'mov edx, 6', 'call 0x50993c0']
    for blk, rec, value in ((err, 0x64b66a0, ['add rbx, 8', 'lea rsi, [0x459540]', 'lea rdi, [rsp + 8]',
                                              'mov edx, 8', 'mov rcx, rbx', 'call %#x' % STRING_FIELD]),
                            (ok, 0x64b6678, ['lea rsi, [0x459540]', 'lea rdi, [rsp + 8]', 'mov edx, 8',
                                             'mov rcx, rbx', 'call %#x' % FDES['response_field'][0]])):
        a, b = find(blk, [s.replace('%#x', '%#x' % rec) for s in status]), find(blk, value)
        need(a is not None and b is not None and a < b, 'envelope block of record %#x' % rec)
    for va, expected in ENVELOPE_RECORDS.items():
        need(record(elf, va) == expected, 'envelope record %#x is %s' % (va, record(elf, va)))
    need('jmp %#x' % FDES['success_json'][0] in texts(body(elf, 'response_field')), 'response field tail call')

    rows = body(elf, 'success_json')
    starts = {r['va'] for r in rows}
    arms = [SUCCESS_JSON_TABLE + v for v in elf.i32s(SUCCESS_JSON_TABLE, len(LABELS))]
    writers = []
    for tag, arm in enumerate(arms):
        need(arm in starts, 'FActionSuccess arm %d is not an instruction start' % tag)
        blk = block(rows, arm)
        recs = [r['target'] for r in blk if r['text'].startswith('lea rcx, [')
                and RECORDS[0] <= (r['target'] or 0) < RECORDS[1]]
        need(recs[:1] == [RECORD0 + RECORD_STRIDE * tag], 'arm %d does not use record %d' % (tag, tag))
        got = record(elf, recs[0])
        need(got == ('FActionSuccess', LABELS[tag], tag), 'record %d is %s' % (tag, got))
        t = texts(blk)
        has_data = 'lea rsi, [0x45a158]' in t
        need(has_data == (tag != 14), 'arm %d data field' % tag)
        calls = [r['target'] for r in blk[t.index('lea rsi, [0x45a158]'):] if r['text'].startswith('call 0x')] \
            if has_data else [None]
        need(calls, 'arm %d has no data writer' % tag)
        writers.append(calls[0])
    need(writers[0] == FDES['order_data'][0] and writers[1] == FDES['cancel_data'][0], 'order/cancel data writers')

    # order: {"statuses": [ ... ]} with 0x30-byte items
    need('jmp %#x' % FDES['order_statuses'][0] in texts(body(elf, 'order_data')), 'order data tail call')
    statuses = ['lea rsi, [0x459590]', 'mov rdi, rsp', 'mov edx, 8']
    need(find(body(elf, 'order_statuses'), statuses + ['call %#x' % FDES['order_field'][0]]) is not None,
         'order statuses field')
    of = texts(body(elf, 'order_field'))
    need(of.count('call %#x' % FDES['order_status'][0]) == 2 and of.count('add r14, 0x30') == 2, 'order item stride')
    rows = body(elf, 'order_status')
    starts = {r['va'] for r in rows}
    status_arms = [ORDER_STATUS_TABLE + v for v in elf.i32s(ORDER_STATUS_TABLE, len(ORDER_LABELS))]
    labels = []
    for k, arm in enumerate(status_arms):
        need(arm in starts, 'order status arm %d is not an instruction start' % k)
        blk = block(rows, arm)
        lits = [j for j, r in enumerate(blk) if r['text'].startswith('lea rsi, [')
                and NAMES[0] <= (r['target'] or 0) < NAMES[1]]
        need(lits and lits[0] + 1 < len(blk), 'order status arm %d has no literal' % k)
        length = re.fullmatch(r'mov edx, (0x[0-9a-f]+|\d+)', blk[lits[0] + 1]['text'])
        need(length, 'order status arm %d literal length' % k)
        labels.append(elf.read(blk[lits[0]]['target'], int(length.group(1), 0)).decode())
    need(tuple(labels) == ORDER_LABELS, 'order status labels %s' % labels)
    run(rows, status_arms[4], ['mov r15, qword ptr [r14 + 0x10]', 'mov r14, qword ptr [r14 + 0x18]'],
        'order error item reads the String at +8')

    # cancel: {"statuses": [ ... ]} with 0x18-byte items
    need('jmp %#x' % FDES['cancel_statuses'][0] in texts(body(elf, 'cancel_data')), 'cancel data tail call')
    need(find(body(elf, 'cancel_statuses'), statuses + ['call %#x' % FDES['cancel_field'][0]]) is not None,
         'cancel statuses field')
    cf = texts(body(elf, 'cancel_field'))
    need(cf.count('call %#x' % FDES['cancel_status'][0]) == 2 and cf.count('add r14, 0x18') == 2,
         'cancel item stride')
    cs = FDES['cancel_status'][0]
    rows = body(elf, 'cancel_status')
    run(rows, cs + 5, ['xor eax, eax', 'cmp rax, qword ptr [rdi]', 'jno +0x59'], 'cancel item niche test')
    run(rows, cs + 0x2b, ['lea rsi, [0x91f27c]', 'mov edx, 7'], 'cancel success literal')
    run(rows, cs + 0x59, ['mov r14, qword ptr [rdi + 8]', 'mov r15, qword ptr [rdi + 0x10]'], 'cancel error string')
    run(rows, cs + 0x98, ['lea rsi, [0x91f277]', 'mov edx, 5'], 'cancel error key')
    facts['labels'] = dict(envelope=2, success=len(LABELS), order_status=len(labels), cancel_status=2)
    return writers, status_arms, (cs + 0x2b, cs + 0x98)


# Success tags 8 (token), 9 (spot) and 10 (validatorVote): the step from the
# reply to the data and the data writer. TOKEN_STEP and VOTE_TEST are the
# instructions that the controls patch.
SCALAR_ARMS = {8: ('add rbx, 8', 'u64_data'), 9: ('add rbx, 8', 'u64_data'), 10: ('inc rbx', 'vote_data')}
U64_TEXT, TOKEN_STEP, VOTE_TEST = 0x4dfe400, 0x4d8e7e3, 0x5079d6c
# Success tags 2 (createVault), 5 (twapCancel), 7 (createSubAccount) and 11
# (governanceProposal). 0x4e1c250 is the hex writer of the cloid field too.
DATA_ARMS = {2: ('inc rbx', 'address_data'), 5: ('add rbx, 8', 'twap_cancel_data'), 7: ('inc rbx', 'address_data'),
             11: ('inc rbx', 'proposal_data')}
HEX_TEXT, TWAP_STATUS = 0x4e1c250, 0x5184170
HEX_CALLS = {'address_data': (0x506d20d, 0x2a, 0x14), 'proposal_data': (0x5073be9, 0x42, 0x20)}
TWAP_STEP = 0x4d8e5f7


def check_scalars(elf, facts):
    """Token and spot write the u64 at +8 in decimal; validatorVote writes bit 0 of the byte at +1."""
    S = {k: v[0] for k, v in FDES.items()}
    rows = body(elf, 'success_json')
    t = texts(rows)
    for tag, (step, role) in list(SCALAR_ARMS.items()) + list(DATA_ARMS.items()):
        record = 'lea rcx, [%#x]' % (RECORD0 + RECORD_STRIDE * tag)
        need(t.count(record) == 1, 'success arm %d record' % tag)
        at = t.index(record)
        hit = find(rows[at:at + 16], [step, 'lea rsi, [0x45a158]', 'lea rdi, [rsp + 8]', 'mov edx, 4', 'mov rcx, rbx',
                                      'call %#x' % S[role]])
        need(hit is not None, 'success arm %d passes the reply %s to %#x' % (tag, step, S[role]))
        if tag == 8:
            need(rows[at + hit]['va'] == TOKEN_STEP, 'token step at %#x' % TOKEN_STEP)
        if tag == 5:
            need(rows[at + hit]['va'] == TWAP_STEP, 'twapCancel step at %#x' % TWAP_STEP)
    vote = body(elf, 'vote_data')
    run(vote, 0x5079d47, ['movzx ebp, byte ptr [rbx]'], 'validatorVote reads the byte')
    run(vote, VOTE_TEST, ['test bpl, 1', 'je +0xd7'], 'validatorVote tests bit 0')
    run(vote, 0x5079d8a, ['mov dword ptr [rax + rsi], 0x65757274', 'add rsi, 4'], 'validatorVote writes true')
    run(vote, 0x5079daf, ['mov byte ptr [rax + rsi + 4], 0x65', 'mov dword ptr [rax + rsi], 0x736c6166',
                          'add rsi, 5'], 'validatorVote writes false')
    need('call %#x' % U64_TEXT in texts(body(elf, 'u64_data')), 'u64 writer formats through %#x' % U64_TEXT)
    facts['scalar_arms'] = dict(token='+8 -> %#x' % S['u64_data'], spot='+8 -> %#x' % S['u64_data'],
                                validatorVote='+1 bit 0 -> %#x' % S['vote_data'])
    # The two hex writers: buffer of 2 + 2n bytes, n input bytes from the step's pointer.
    for role, (va, buffer, count) in HEX_CALLS.items():
        run(body(elf, role), va, ['mov esi, %#x' % buffer, 'mov ecx, %#x' % count, 'mov rdx, rbx', 'mov r8, r14',
                                  'call %#x' % HEX_TEXT], '%s writes %d bytes as hex' % (role, count))
    need('jmp %#x' % TWAP_STATUS in texts(body(elf, 'twap_cancel_data')), 'twapCancel status writer tail call')
    # Tag 5 in the success converter: nested word 0x1a2 stores the capacity niche at +8.
    conv = body(elf, 'success_converter')
    run(conv, 0x36aedf1, ['cmp word ptr [rsi + 0x10], 0x1a2', 'jne +0x296', 'movabs r15, 0x8000000000000000',
                          'jmp +0x30f'], 'twapCancel success niche')
    run(conv, 0x36aef0f, ['mov qword ptr [rdi + 8], r15', 'movaps xmm0, xmmword ptr [rsp + 0xa0]',
                          'movups xmmword ptr [rdi + 0x10], xmm0', 'mov byte ptr [rdi], bl'], 'twapCancel reply store')
    facts['data_arms'] = dict(createVault='+1, 20 bytes hex -> %#x' % S['address_data'],
                              createSubAccount='+1, 20 bytes hex -> %#x' % S['address_data'],
                              governanceProposal='+1, 32 bytes hex -> %#x' % S['proposal_data'],
                              twapCancel='+8 -> %#x -> %#x' % (S['twap_cancel_data'], TWAP_STATUS))


def check_items(elf, facts, status_arms):
    """Filled and resting items: field offsets, keys, the quantity helper and the allocator slots."""
    for va, text in ITEM_KEYS.items():
        need(elf.read(va, len(text)) == text, 'literal at %#x' % va)
    S = {k: v[0] for k, v in FDES.items()}
    rows = body(elf, 'order_status')
    rel = lambda va: '+%#x' % (va - S['order_status'])  # noqa: E731
    filled, resting = block(rows, status_arms[0]), block(rows, status_arms[1])
    for arm, name in ((filled, 'filled'), (resting, 'resting')):
        need(texts(arm)[0] == 'movzx ebp, byte ptr [r14 + 1]', '%s arm reads the cloid option byte at +1' % name)
    for seq in (['lea rsi, [0x91f2d1]', 'mov edx, 6'], ['lea rcx, [r14 + 0x18]'],
                ['mov word ptr [rsp], 0x100', 'mov qword ptr [rsp + 8], rbx', 'lea rsi, [0x91f2d7]', 'mov rdi, rsp',
                 'mov edx, 7', 'call %#x' % S['quantity_field']],
                ['lea rcx, [r14 + 0x20]', 'lea rsi, [0x91f2de]', 'mov rdi, rsp', 'mov edx, 5',
                 'call %#x' % S['quantity_field']],
                ['lea rcx, [r14 + 0x28]', 'lea rsi, [0x91e438]', 'mov rdi, rsp', 'mov edx, 3', 'call %#x' % S['oid_field']],
                ['test bpl, bpl', 'je %s' % rel(0x5189b34), 'inc r14', 'mov rdi, rsp', 'mov rsi, r14',
                 'call %#x' % S['cloid_key']],
                ['mov rdi, rsp', 'call %#x' % S['filled_end']]):
        need(find(filled, seq) is not None, 'filled arm lacks %s' % seq)
    for seq in (['lea rsi, [0x91f2e3]', 'mov edx, 7'], ['lea rcx, [r14 + 0x18]'],
                ['lea rsi, [0x91e438]', 'lea rdi, [rsp + 0x10]', 'mov edx, 3', 'call %#x' % S['oid_field']],
                ['inc r14', 'lea rsi, [0x91e452]', 'lea rdi, [rsp + 0x10]', 'mov edx, 5', 'mov rcx, r14',
                 'call %#x' % S['cloid_field']]):
        need(find(rows[index(rows, status_arms[1]):], seq) is not None, 'resting arm lacks %s' % seq)
    run(body(elf, 'cloid_key'), S['cloid_key'] + 8, ['lea rsi, [0x91e452]', 'mov edx, 5', 'jmp %#x' % S['cloid_field']],
        'cloid key')
    need('jmp %#x' % S['quantity_value'] in texts(body(elf, 'quantity_field')), 'quantity field tail call')
    run(body(elf, 'quantity_value'), S['quantity_value'] + 0xc,
        ['movsd xmm0, qword ptr [rdi]', 'lea rdi, [rsp + 8]', 'call qword ptr [0x64e5bd8]'],
        'quantity value loads a binary64 and calls the helper')
    for slot, target in CALL_SLOTS.items():
        need(elf.rel.get(slot) == target, 'slot %#x does not hold %#x' % (slot, target))
    helper = body(elf, 'quantity_text')
    run(helper, S['quantity_text'] + 0x1a, ['mov rax, qword ptr [0x64e0a78]', 'mov qword ptr [rsp + 0x30], rax',
                                       'lea rsi, [%#x]' % TEMPLATE, 'lea rdi, [rsp + 8]', 'lea rdx, [rsp + 0x28]',
                                       'call qword ptr [0x64df6e8]'], 'quantity helper formats one argument')
    need(elf.read(TEMPLATE, len(TEMPLATE_BYTES)) == TEMPLATE_BYTES, 'quantity template bytes')
    flags, precision = struct.unpack_from('<IH', TEMPLATE_BYTES, 1)
    need(TEMPLATE_BYTES[0] == 0xc5 and flags & 0x10000000 and precision == 10 and TEMPLATE_BYTES[7] == 0,
         'quantity template is not one argument with precision 10')
    run(helper, S['quantity_text'] + 0x50, ['cmp byte ptr [r14 + rax - 1], 0x30', 'jne +0x81', 'nop dword ptr [rax + rax]',
                                       'cmp rax, 1', 'je +0xdb', 'cmp word ptr [r14 + rax - 2], 0x302e', 'je +0xe6',
                                       'lea rcx, [rax - 1]', 'cmp byte ptr [r14 + rax - 2], 0x30', 'mov rax, rcx',
                                       'je +0x60'], 'quantity trim loop')
    run(helper, S['quantity_text'] + 0x89, ['cmp rcx, 4', 'jne +0xf4', 'cmp dword ptr [r14], 0x302e302d', 'jne +0xf4',
                                       'mov edi, 3', 'call qword ptr [0x64df480]', 'test rax, rax', 'je +0x110',
                                       'mov byte ptr [rax + 2], 0x30', 'mov word ptr [rax], 0x2e30'],
        'quantity negative zero rule')
    d = texts(body(elf, 'float_display'))
    need(d[3:5] == ['test esi, 0x10000000', 'jne +0x22'] and d[-3:] == ['movzx edx, word ptr [rax + 0x16]',
                                                                        'mov rdi, rax', 'jmp 0x167bc20'],
         'Display takes the exact path when the precision flag is set')
    for slot, (target, role) in ALLOCATOR.items():
        need(elf.rel.get(slot) == target, 'allocator slot %#x (%s)' % (slot, role))
    g = body(elf, 'finish_grow')
    run(g, S['finish_grow'] + 0x75, ['mov rdi, r8', 'mov rsi, r14', 'call qword ptr [0x64df588]'], 'realloc call')
    run(g, S['finish_grow'] + 0xae, ['mov rdi, r14', 'call qword ptr [0x64df480]'], 'alloc call')
    need(find(g, ['test rsi, rsi', 'je +0x83']) is not None, 'finish_grow branches on the old capacity')
    need('call %#x' % S['finish_grow'] in texts(body(elf, 'reserve')), 'reserve calls finish_grow')
    facts['item_fields'] = dict(filled='totalSz@0x18 avgPx@0x20 oid@0x28 cloid@1', resting='oid@0x18 cloid@1')
    facts['quantity_template'] = dict(flags='%#x' % flags, precision=precision)


# Emulated JSON vectors: the target's own writer 0x59227c0 runs in the shared
# interpreter of tools/x86_115.py on replies laid out as the converters write
# them. RELATIVE slots read their addends. memcpy, memmove and memset are
# served through their dynamic relocations and the three allocator roles in
# SERVED through a bump allocator; every other call runs as target code.
H = X.HEAP_BASE
WRITER, SERIALIZER, REPLY, TEXTS, ITEMS, BUFFER, ARENA = (H, H + 0x40, H + 0x100, H + 0x800, H + 0x4000,
                                                          H + 0x10000, H + 0x100000)
BUFFER_BYTES = 0x10000
DANGLING = 1  # Vec::new(): capacity 0 and a dangling pointer, so the first write grows the buffer
NONE_CAPACITY = 0x8000000000000000
SIGN = 1 << 63
STEP_LIMIT = 1_000_000
TEXT = {
    'plain': b'Referrer already set',
    'masked': b'Unexpected error (code=356)',
    'length': b'Invalid input length',
    'escapes': b'quote " back \\ nl \n tab \t bell \x07 del \x7f utf8 \xc3\xa9',
    're017': 'bad\n"price \u00b5'.encode(),
    'ascii': bytes(range(0x80)) + '\u00e9\u20ac\U0001f600'.encode(),
    'empty': b'',
}


def bits(value):
    return struct.unpack('<Q', struct.pack('<d', value))[0]


CLOID_AF = bytes(15) + b'\xaf'
ADDRESS_MIX = bytes.fromhex('00112233445566778899aabbccddeeff0a0b0c0d')
ADDRESS_LOW = bytes(19) + b'\x01'
PROPOSAL = bytes(range(0xe0, 0x100))
CLOID_MIX = bytes.fromhex('0123456789abcdeffedcba9876543210')
OIDS = (0, 1, 9, 10, 99, 100, 12345, 0xffffffff, 1 << 32, 10 ** 19 - 1, SIGN, 2 ** 64 - 1)
# Each value v is written as totalSz and -v (sign bit flipped) as avgPx. Values
# from 1e78 up reach SSE shifts in Big32x40::mul_pow2 0x167de30 that the
# interpreter does not decode, so the largest one here is 1e77.
QUANTITIES = (0.0, 12.5, 100.0, 1.0, 0.5, 0.25, 0.1, 0.1 + 0.2, 0.05, 1e-05, 1 / 3, 2 / 3, math.pi, 1234.5678,
              1e-10, 1e-11, 5e-11, 1.5e-10, 2.5e-10, 2.0 ** -11, 3 * 2.0 ** -11, 5 * 2.0 ** -11, 2.0 ** -12,
              0.99999999999, 0.99999999995, 9.99999999995, 1.00000000005, 123456789.123456789, 1e15, 2.0 ** 53,
              2.0 ** 64, 1e21, 1e22, 1e23, 1e77, 5e-324, sys.float_info.min, 1e-300, math.inf, math.nan)
CASES = (  # name, reply tag, payload
    ('error', 15, 'plain'),
    ('error_masked', 15, 'masked'),
    ('error_escapes', 15, 'escapes'),
    ('default', 14, None),
    ('order', 0, [('error', 'length'), 2, 3]),
    ('order_one_error', 0, [('error', 'length')]),
    ('order_empty', 0, []),
    ('cancel', 1, [None, 'plain']),
    ('cancel_empty', 1, []),
    # The fixture of RE-017-node115-replica-order-json/order_wire.rs.
    ('order_re017', 0, [('filled', bits(0.0), bits(12.5), 128, CLOID_AF), 2, ('resting', 2 ** 64 - 1, None), 3,
                        ('error', 're017')]),
    ('order_cloids', 0, [('resting', 0, bytes(16)), ('resting', 1, b'\xff' * 16),
                         ('filled', bits(1.0), bits(-2.0), 2, CLOID_MIX)]),
    ('order_oids', 0, [('resting', oid, None) for oid in OIDS]),
    ('order_quantities', 0, [('filled', bits(v), bits(v) ^ SIGN, k, None) for k, v in enumerate(QUANTITIES)]),
    # Inputs that node115-replica-response-json also writes: errors, token,
    # spot and validatorVote. Tags 8 and 9 carry 8 bytes at +8, tag 10 one
    # byte at +1 (RE-010-node115-action-error-replies/success-arms.tsv).
    ('error_ascii', 15, 'ascii'),
    ('error_empty', 15, 'empty'),
    ('token', 8, 2 ** 64 - 1),
    ('spot', 9, SIGN),
    ('validator_vote', 10, 1),
    ('validator_vote_false', 10, 0),
    # Tags 2 and 7 copy 20 bytes and tag 11 copies 32 bytes to +1. Tag 5 holds
    # an optional error String at +8: capacity 0x8000000000000000 is success.
    ('create_vault', 2, ADDRESS_MIX),
    ('create_sub_account', 7, ADDRESS_LOW),
    ('governance_proposal', 11, PROPOSAL),
    ('twap_cancel', 5, None),
    ('twap_cancel_error', 5, 'length'),
)


def q(*words):
    return struct.pack('<%dQ' % len(words), *words)


class Heap:
    """Bump allocator for the served allocator slots. It never reuses memory,
    and a free must name a live block with the size it was allocated with."""

    def __init__(self):
        self.calls = collections.Counter()
        self.reset()

    def reset(self):
        self.next, self.live = ARENA, {}

    def take(self, size):
        need(0 < size <= BUFFER_BYTES, 'allocation of %#x bytes' % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= X.HEAP_BASE + X.HEAP_SIZE, 'allocator arena exhausted')
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls['malloc'] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls['realloc'] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, 'realloc of %#x, which is not a live block' % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls['sdallocx'] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xffffffff
        need(self.live.get(at) == size and flags == 0,
             'sdallocx(%#x, %#x, %#x) does not free a live block with its size' % (at, size, flags))
        del self.live[at]


def refuse(role):
    def hook(m):
        raise Fail('unexpected %s call' % role)
    return hook


def memcpy(m):
    m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def memset(m):
    m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xff]) * m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def serve(machine, img, heap):
    """Install the stubs and return the FDE starts that they replace."""
    replaced = set()
    for slot, (target, role) in ALLOCATOR.items():
        need(img.relative().get(slot) == target, 'allocator slot %#x' % slot)
        machine.slots[target] = machine.calls[target] = getattr(heap, role) if role in SERVED else refuse(role)
        replaced.add(target)
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']
    hooks = {b'memcpy': memcpy, b'memmove': memcpy, b'memset': memset}
    found = set()
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            name = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            name = img.blob[name:img.blob.index(b'\0', name)]
            if name in hooks:
                fake = 0xFEED0000 + 8 * len(found)
                machine.memory.statics[slot] = fake
                machine.slots[fake] = hooks[name]
                found.add(name)
    need(found == set(LIBC), 'libc slots %s' % sorted(found))
    return replaced


def order_slot(item, string):
    """One 0x30-byte order item as 0x420ca80 writes it. Bytes it leaves
    unwritten keep the heap marker 0xa5, and an absent cloid keeps 0x5a."""
    slot = bytearray(b'\xa5' * 0x30)
    if isinstance(item, int):  # 2 waitingForFill, 3 waitingForTrigger
        slot[0] = item
    elif item[0] == 'error':
        slot[0] = 4
        slot[8:0x20] = string(item[1])
    else:
        kind, *fields, cloid = item  # filled: size, price, oid; resting: oid
        slot[0] = ('filled', 'resting').index(kind)
        slot[1] = cloid is not None
        slot[2:0x12] = b'\x5a' * 16 if cloid is None else cloid
        slot[0x18:0x18 + 8 * len(fields)] = q(*fields)
    return bytes(slot)


def run_case(machine, heap, name, tag, payload, grow):
    mem = machine.memory
    mem.reset()
    heap.reset()
    mem.put_bytes(WRITER, q(0, DANGLING, 0) if grow else q(BUFFER_BYTES, BUFFER, 0))
    mem.put_bytes(SERIALIZER, q(WRITER))
    at = [TEXTS]

    def string(key):
        text = TEXT[key]
        mem.put_bytes(at[0], text)
        at[0] += len(text) + 8
        return q(len(text), at[0] - len(text) - 8, len(text))
    if tag == 15:
        reply = bytes([15]) + bytes(7) + string(payload)
    elif tag == 14:
        reply = bytes([14]) + bytes(7)
    elif tag in (8, 9):
        reply = bytes([tag]) + b'\xa5' * 7 + q(payload)
    elif tag == 10:
        reply = bytes([tag, payload]) + b'\xa5' * 6
    elif tag in (2, 7, 11):
        reply = bytes([tag]) + payload + b'\xa5' * (0x3f - len(payload))
    elif tag == 5:
        reply = bytes([tag]) + b'\xa5' * 7 + (q(NONE_CAPACITY, 0, 0) if payload is None else string(payload))
    else:
        if tag == 0:
            items = b''.join(order_slot(item, string) for item in payload)
        else:
            items = b''.join(q(NONE_CAPACITY, 0, 0) if item is None else string(item) for item in payload)
        mem.put_bytes(ITEMS, items)
        reply = bytes([tag]) + bytes(7) + q(len(payload), ITEMS, len(payload))
    mem.put_bytes(REPLY, reply + bytes(0x40 - len(reply)))
    try:
        rax = machine.run(FDES['envelope_json'][0], {X.RDI: REPLY, X.RSI: SERIALIZER})
    except (X.Halt, X.EvidenceError, X.Panicked) as e:
        raise Fail('emulation of %s stopped: %s' % (name, e))
    need(rax == 0, 'emulated writer of %s returned %#x' % (name, rax))
    cap, ptr, length = struct.unpack('<3Q', mem.bytes_at(WRITER, 24))
    if grow:
        need(heap.live == {ptr: cap} and length <= cap, 'growth of %s leaves %s' % (name, heap.live))
    else:
        need(cap == BUFFER_BYTES and ptr == BUFFER and not heap.live, 'emulated writer of %s reallocated' % name)
    return mem.bytes_at(ptr, length), cap


def emulate(data, patches=None, names=None):
    """Run every case twice: into a preallocated buffer and into an empty
    Vec that the writer must grow. Both must give the same bytes."""
    img = X.Image(data)
    machine = X.Machine(img, patches)
    machine.step_limit = STEP_LIMIT
    machine.memory.statics.update(img.relative())
    heap = Heap()
    machine.real = frozenset(img.starts) - serve(machine, img, heap)
    out, capacities = [], {}
    for name, tag, payload in CASES:
        if names is not None and name not in names:
            continue
        fixed, _ = run_case(machine, heap, name, tag, payload, grow=False)
        grown, capacities[name] = run_case(machine, heap, name, tag, payload, grow=True)
        need(fixed == grown, 'growth changes the output of %s' % name)
        out.append((name, fixed.decode()))
    return out, sorted({img.fde(pc)[0] for pc in machine.seen}), capacities, dict(sorted(heap.calls.items()))


def quantity_rows(rows):
    """(bit pattern, text) for every totalSz and avgPx of the quantity case."""
    statuses = json.loads(dict(rows)['order_quantities'])['response']['data']['statuses']
    need(len(statuses) == len(QUANTITIES), 'quantity case length')
    out = []
    for k, (value, status) in enumerate(zip(QUANTITIES, statuses)):
        need(list(status) == ['filled'] and list(status['filled']) == ['totalSz', 'avgPx', 'oid']
             and status['filled']['oid'] == k, 'quantity item %d is %s' % (k, status))
        out.append((bits(value), status['filled']['totalSz']))
        out.append((bits(value) ^ SIGN, status['filled']['avgPx']))
    return out


def re017_fixture():
    """The `res` object of the first entry that RE-017-node115-replica-order-json expects."""
    text = (ROOT / 'research' / 'work-items' / 'RE-017-node115-replica-order-json' / 'order_wire.rs').read_text()
    text = text[text.index('let expected = concat!('):]
    joined = ''.join(re.findall(r'r#"(.*?)"#', text[:text.index(');')]))
    start = joined.index('"res":') + len('"res":')
    return joined[start:joined.index('},{"user"', start)]


def vectors(rows):
    return 'case\tjson\n' + ''.join('%s\t%s\n' % row for row in rows)


def derive(data, base=None):
    if base is None:
        need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    elf = Elf(data, base)
    facts = {}
    check_converters(elf, facts)
    writers, status_arms, cancel_sites = check_json(elf, facts)
    check_items(elf, facts, status_arms)
    check_scalars(elf, facts)
    lines = ['kind\tindex\tlabel\tat\tdata']
    for va, (_, label, k) in sorted(ENVELOPE_RECORDS.items(), key=lambda kv: kv[1][2]):
        lines.append('envelope\t%d\t%s\t%#x\t-' % (k, label, va))
    for k, label in enumerate(LABELS):
        lines.append('success\t%d\t%s\t%#x\t%s' % (k, label, RECORD0 + RECORD_STRIDE * k,
                                                   '%#x' % writers[k] if writers[k] else '-'))
    for k, label in enumerate(ORDER_LABELS):
        lines.append('order_status\t%d\t%s\t%#x\t-' % (k, label, status_arms[k]))
    lines.append('cancel_status\tnone\tsuccess\t%#x\t-' % cancel_sites[0])
    lines.append('cancel_status\tsome\terror\t%#x\t-' % cancel_sites[1])
    return elf, {'wire.tsv': '\n'.join(lines) + '\n'}, facts


def emulation_controls(elf, expected):
    """Patched code or data must change the vectors of the named cases or stop the emulation."""
    S = {k: v[0] for k, v in FDES.items()}
    arms = [ORDER_STATUS_TABLE + v for v in elf.i32s(ORDER_STATUS_TABLE, 5)]

    def data(va, new):
        blob = bytearray(elf.data)
        o = elf.off(va)
        blob[o:o + len(new)] = new
        return bytes(blob)
    cases = [
        ('emulated envelope tests tag 14', elf.data, {S['envelope_json'] + 0xc + 2: 0x0e}, ('error',)),
        ('emulated cancel success length 6', elf.data, {S['cancel_status'] + 0x32 + 1: 6}, ('cancel',)),
        ('emulated fill arm shows trigger',
         data(ORDER_STATUS_TABLE + 8, struct.pack('<i', arms[3] - ORDER_STATUS_TABLE)), None, ('order',)),
        ('emulated quantity precision 9', data(TEMPLATE + 5, b'\x09'), None, ('order_quantities',)),
        ('emulated trim passes the .0 stop', elf.data, {S['quantity_text'] + 0x6d: 0x31}, ('order_quantities',)),
        ('emulated negative zero kept', elf.data, {S['quantity_text'] + 0x92: 0x2b}, ('order_quantities',)),
        ('emulated avgPx reads totalSz', elf.data, {0x5189acf: 0x18}, ('order_re017',)),
        ('emulated cloid always omitted', elf.data, {0x5189b1b: 0xeb}, ('order_re017',)),
        ('emulated resting oid offset 0x20', elf.data, {0x5189d62: 0x20}, ('order_oids',)),
        ('emulated growth keeps the old pointer', elf.data, {S['reserve'] + 0x72: 0x18}, ('order',)),
        ('emulated token reads +0x10', elf.data, {TOKEN_STEP + 3: 0x10}, ('token',)),
        ('emulated validatorVote tests bit 1', elf.data, {VOTE_TEST + 3: 0x02}, ('validator_vote',)),
        ('emulated createVault writes 19 bytes', elf.data, {HEX_CALLS['address_data'][0] + 6: 0x13},
         ('create_vault',)),
        ('emulated governanceProposal writes 31 bytes', elf.data, {HEX_CALLS['proposal_data'][0] + 6: 0x1f},
         ('governance_proposal',)),
        ('emulated twapCancel reads +0x10', elf.data, {TWAP_STEP + 3: 0x10}, ('twap_cancel', 'twap_cancel_error')),
    ]
    results = []
    for name, blob, patches, names in cases:
        try:
            got = dict(emulate(blob, patches, names)[0])
            results.append((name, 'ACCEPTED' if got == {n: expected[n] for n in names}
                            else 'rejected: vectors differ'))
        except Fail as e:
            results.append((name, 'rejected: %s' % e))
    return results


def controls(elf):
    def site(role, text):
        rows = sweep(elf, *FDES[role])
        hits = [r for r in rows if r['text'] == text]
        need(len(hits) == 1, 'control site %s / %s' % (role, text))
        return hits[0]

    def rel32(row, target):
        return row['va'] + 1, struct.pack('<i', target - (row['va'] + row['size']))

    def word(table, k, target):
        return table + 4 * k, struct.pack('<i', target - table)

    def disp32(row, target):
        return row['va'] + row['size'] - 4, struct.pack('<i', target - (row['va'] + row['size']))

    success_arms = [SUCCESS_JSON_TABLE + v for v in elf.i32s(SUCCESS_JSON_TABLE, 15)]
    status_arms = [ORDER_STATUS_TABLE + v for v in elf.i32s(ORDER_STATUS_TABLE, 5)]
    S = {k: v[0] for k, v in FDES.items()}
    cases = [
        ('default label renamed', 0x91678a + 6, b's'),
        ('twapCancel record index', RECORD0 + RECORD_STRIDE * 5 + 32, struct.pack('<I', 6)),
        ('JSON arm 14 reuses arm 0', *word(SUCCESS_JSON_TABLE, 14, success_arms[0])),
        ('envelope tests tag 14', S['envelope_json'] + 0xc + 2, b'\x0e'),
        ('err record index', 0x64b66a0 + 32, struct.pack('<I', 0)),
        ('fill and trigger arms swapped', *word(ORDER_STATUS_TABLE, 2, status_arms[3])),
        ('cancel success literal length', S['cancel_status'] + 0x32 + 1, b'\x06'),
        ('order reply stride', site('order_map', 'add r14, 0x30')['va'] + 3, b'\x28'),
        ('order error tag', S['order_item'] + 0xc6 + 2, b'\x03'),
        ('order flag read through r14', site('order_map', 'movzx esi, byte ptr [r15]')['va'] + 3, b'\x36'),
        ('cancel success niche word', S['cancel_extend'] + 0x9e + 2, b'\xa1'),
        ('cancel error drop retargeted', *rel32(dict(va=S['cancel_extend'] + 0x114, size=5),
                                                CANCEL_ERROR_DROP + 0x10)),
        ('order data tail call retargeted', *rel32(site('order_data', 'jmp %#x' % S['order_statuses']),
                                                   S['cancel_statuses'])),
        ('converter tag 0 calls the cancel map', *rel32(site('success_converter', 'call %#x' % S['order_map']),
                                                        S['cancel_map'])),
        ('cancel reply size', site('cancel_map', 'movabs r15, 0x4924924924924928')['va'] + 2,
         struct.pack('<Q', 0x9249249249249250)),
        ('order error String offset', S['order_status'] + 0x181 + 3, b'\x18'),
        ('avgPx field offset', 0x5189acf, b'\x28'),
        ('cloid option byte at +2', 0x5189ce0, b'\x02'),
        ('quantity template precision 9', TEMPLATE + 5, b'\x09'),
        ('trim stop compares .1', S['quantity_text'] + 0x6d, b'\x31'),
        ('realloc call uses the malloc slot', *disp32(site('finish_grow', 'call qword ptr [0x64df588]'), 0x64df480)),
        ('token arm step 0x10', TOKEN_STEP + 3, b'\x10'),
        ('createSubAccount arm steps back', 0x4d8e4fc + 2, b'\xcb'),
        ('governanceProposal hex length 31', HEX_CALLS['proposal_data'][0] + 6, b'\x1f'),
        ('twapCancel status writer retargeted', *rel32(site('twap_cancel_data', 'jmp %#x' % TWAP_STATUS),
                                                       S['cancel_status'])),
    ]
    results = []
    for name, va, new in cases:
        o = elf.off(va)
        mutant = bytearray(elf.data)
        mutant[o:o + len(new)] = new
        try:
            derive(bytes(mutant), base=elf)
            results.append((name, 'ACCEPTED'))
        except Fail as e:
            results.append((name, 'rejected: %s' % e))
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    elf, files, facts = derive(data)
    rows, functions, capacities, calls = emulate(data)
    files['json-vectors.tsv'] = vectors(rows)
    files['quantity-vectors.tsv'] = 'bits\ttext\n' + ''.join('%016x\t%s\n' % row for row in quantity_rows(rows))
    need(dict(rows)['order_re017'] == re017_fixture(), 'the RE-017 order fixture differs from the target writer')
    facts['emulated_cases'] = len(CASES)
    facts['emulated_functions'] = '%d: %s' % (len(functions), ' '.join('%#x' % f for f in functions))
    facts['grown_capacities'] = capacities
    facts['allocator_calls'] = calls
    facts['re017_fixture'] = 'equal to order_re017'
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        else:
            need(path.read_text() == text, '%s differs from the derived table' % name)
    ctl = controls(elf) + emulation_controls(elf, dict(rows))
    log = ['input %s %s' % (BINARY.relative_to(ROOT), PIN)]
    log += ['%s: %s' % (k, json.dumps(v, sort_keys=True)) for k, v in sorted(facts.items())]
    log += ['control %-40s %s' % row for row in ctl]
    accepted = [n for n, r in ctl if r == 'ACCEPTED']
    log.append('controls %d rejected %d accepted' % (len(ctl) - len(accepted), len(accepted)))
    print('\n'.join(log))
    if accepted:
        raise SystemExit('corruption accepted: %s' % accepted)


if __name__ == '__main__':
    main()
