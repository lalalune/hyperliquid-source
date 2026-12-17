#!/usr/bin/env python3
"""RE-010 #3924. Order and cancel item replies of the node #115 router.

Re-derives the claims of README.md from the pinned ELF: the success converter
arms for reply tags 0 and 1 (0x36aec00), their item converters (0x3d72170 ->
0x420ca80 and 0x3d72990 -> 0x3d3a360), and the serde_json writers that render
a reply in its JSON form: envelope 0x59227c0, FActionSuccess 0x4d8e0a0, order
statuses 0x51899c0 and cancel statuses 0x51837d0. The ELF is read as data and
the JSON writer is interpreted by tools/x86_115.py; the binary is not run.

    python3 research/work-items/RE-010-node115-order-cancel-replies/verify.py
    python3 research/work-items/RE-010-node115-order-cancel-replies/verify.py --write

The default mode compares wire.tsv and json-vectors.tsv with the derived
tables and then requires every corruption control to fail validation. MIT.
"""
import argparse
import hashlib
import json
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


# Emulated JSON vectors: the target's own writer 0x59227c0 runs in the shared
# interpreter of tools/x86_115.py on replies laid out as the converters write
# them. RELATIVE slots read their addends; memcpy is the only external call.
H = X.HEAP_BASE
WRITER, SERIALIZER, REPLY, ITEMS, TEXTS, BUFFER = H, H + 0x40, H + 0x100, H + 0x200, H + 0x800, H + 0x1000
NONE_CAPACITY = 0x8000000000000000
TEXT = {
    'plain': b'Referrer already set',
    'masked': b'Unexpected error (code=356)',
    'length': b'Invalid input length',
    'escapes': b'quote " back \\ nl \n tab \t bell \x07 del \x7f utf8 \xc3\xa9',
}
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
)


def q(*words):
    return struct.pack('<%dQ' % len(words), *words)


def emulate(data, patches=None):
    img = X.Image(data)
    machine = X.Machine(img, patches)
    machine.real = frozenset(img.starts)
    machine.memory.statics.update(img.relative())
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']

    def memcpy(m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]
    copies = 0
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            name = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            if img.blob[name:img.blob.index(b'\0', name)] == b'memcpy':
                machine.memory.statics[slot] = 0xFEED0000 + 8 * copies
                machine.slots[0xFEED0000 + 8 * copies] = memcpy
                copies += 1
    need(copies, 'no memcpy slot')
    out = []
    for name, tag, payload in CASES:
        mem = machine.memory
        mem.reset()
        mem.put_bytes(WRITER, q(0x2000, BUFFER, 0))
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
        else:
            items = b''
            for item in payload:
                if tag == 0 and isinstance(item, int):
                    items += bytes([item]) + bytes(0x2f)
                elif tag == 0:
                    items += bytes([4]) + bytes(7) + string(item[1]) + bytes(0x10)
                else:
                    items += q(NONE_CAPACITY, 0, 0) if item is None else string(item)
            mem.put_bytes(ITEMS, items)
            reply = bytes([tag]) + bytes(7) + q(len(payload), ITEMS, len(payload))
        mem.put_bytes(REPLY, reply + bytes(0x40 - len(reply)))
        try:
            rax = machine.run(FDES['envelope_json'][0], {X.RDI: REPLY, X.RSI: SERIALIZER})
        except (X.Halt, X.EvidenceError, X.Panicked) as e:
            raise Fail('emulation of %s stopped: %s' % (name, e))
        need(rax == 0, 'emulated writer of %s returned %#x' % (name, rax))
        cap, ptr, length = struct.unpack('<3Q', mem.bytes_at(WRITER, 24))
        need(cap == 0x2000 and ptr == BUFFER, 'emulated writer of %s reallocated' % name)
        out.append((name, mem.bytes_at(BUFFER, length).decode()))
    return out, sorted({img.fde(pc)[0] for pc in machine.seen})


def vectors(rows):
    return 'case\tjson\n' + ''.join('%s\t%s\n' % row for row in rows)


def derive(data, base=None):
    if base is None:
        need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    elf = Elf(data, base)
    facts = {}
    check_converters(elf, facts)
    writers, status_arms, cancel_sites = check_json(elf, facts)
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
    S = {k: v[0] for k, v in FDES.items()}
    arms = [ORDER_STATUS_TABLE + v for v in elf.i32s(ORDER_STATUS_TABLE, 5)]
    data = bytearray(elf.data)
    o = elf.off(ORDER_STATUS_TABLE + 8)
    data[o:o + 4] = struct.pack('<i', arms[3] - ORDER_STATUS_TABLE)
    cases = [
        ('emulated envelope tests tag 14', elf.data, {S['envelope_json'] + 0xc + 2: 0x0e}),
        ('emulated cancel success length 6', elf.data, {S['cancel_status'] + 0x32 + 1: 6}),
        ('emulated fill arm shows trigger', bytes(data), None),
    ]
    results = []
    for name, blob, patches in cases:
        try:
            got = vectors(emulate(blob, patches)[0])
            results.append((name, 'ACCEPTED' if got == expected else 'rejected: vectors differ'))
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
    rows, functions = emulate(data)
    files['json-vectors.tsv'] = vectors(rows)
    facts['emulated_cases'] = len(CASES)
    facts['emulated_functions'] = '%d: %s' % (len(functions), ' '.join('%#x' % f for f in functions))
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text)
        else:
            need(path.read_text() == text, '%s differs from the derived table' % name)
    ctl = controls(elf) + emulation_controls(elf, files['json-vectors.tsv'])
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
