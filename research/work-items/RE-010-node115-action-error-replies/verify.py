#!/usr/bin/env python3
"""RE-010 #3924. Action error replies after the node #115 router.

Re-derives the claims of README.md from the pinned ELF: three 586-byte reply
converter copies (0x25f77a0, 0x46de430, 0x4e4c690) that share one 418-tag
policy, the public-code function 0x46f3210 and its table, the forced
LazyLock<StaticConfig>, the six callers of the first copy and the arm map of
the success converter 0x36aec00. The ELF is read as data. Nothing is run.

    python3 research/work-items/RE-010-node115-action-error-replies/verify.py
    python3 research/work-items/RE-010-node115-action-error-replies/verify.py --write

The default mode compares the generated tables with the committed files and
then requires every corruption control to fail semantic validation. MIT.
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
import action_wire_error_display_115 as display  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
COPIES = (0x25f77a0, 0x46de430, 0x4e4c690)
SIZE = 586
TAGS = 418
ARM = {0x27: 'display', 0x9a: 'display_flagged', 0x120: 'masked'}
CLASS_COUNTS = {'display': 183, 'display_flagged': 168, 'masked': 67}
STORE, PANIC_A, PANIC_B, FORCE = 0x177, 0x192, 0x1b9, 0x1e0
CODE_FN, CODE_END, CODE_TABLE = 0x46f3210, 0x46f321e, 0x7de728
TEMPLATE_VA = 0x449bd4
TEMPLATE = b'\x17Unexpected error (code=\xc0\x01)\x00'
MESSAGE = b'a Display implementation returned an error unexpectedly'
RUSTC = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'  # rustc 1.95.0 sysroot
STRING_RS = (RUSTC + 'alloc/src/string.rs', 2916, 14)
ONCE_RS = (RUSTC + 'std/src/sync/once.rs', 219, 20)
LAZY, ONCE_STATE, INIT = 0x64f06c0, 0x64f0710, 0x17785f0
CLOSURE_VTABLE, ONCE_LOCATION = 0x6411220, 0x6411248
SUCCESS, SUCCESS_END, SUCCESS_TABLE, SUCCESS_TAGS = 0x36aec00, 0x36aef61, 0x799db0, 15
# Codegen-unit duplicates: only these data addresses differ between copies.
PER_COPY = {
    0x25f77a0: dict(table=0x5f0510, writer=0x6433078, message=0x5f218f,
                    error_vtable=0x6433540, location=0x64330a8),
    0x46de430: dict(table=0x7d7b94, writer=0x6493700, message=0x7db90e,
                    error_vtable=0x6493748, location=0x6493730),
    0x4e4c690: dict(table=0x9179b8, writer=0x649daa0, message=0x9187cf,
                    error_vtable=0x649db78, location=0x649dad0),
}
# GOT slot -> R_X86_64_RELATIVE addend, shared by all three copies.
SLOTS = {
    0x64e28a0: (0x46ef710, 'action error Display'),
    0x64e5fa8: (CODE_FN, 'public code'),
    0x64e0270: (0x1688a20, '<u32 as Display>::fmt'),
    0x64df6e8: (0x141e3a0, 'alloc::fmt::format::format_inner'),
    0x64e0918: (LAZY, 'LazyLock<StaticConfig>'),
    0x64df9f0: (0x5c87d50, 'std futex Once::call'),
    0x64df6a0: (0x1680c30, 'core::result::unwrap_failed'),
    0x64df4a0: (0x635de30, 'sdallocx'),
}
# Names of the shared slot targets as registered by other packets.
REGISTERED = {
    0x1688a20: 'core3fmt3num3impm', 0x141e3a0: 'format_inner',
    0x5c87d50: 'Once4call', 0x1680c30: 'unwrap_failed',
    0x17785f0: 'StaticConfig::new', 0x1774c80: 'LazyLock<StaticConfig>',
    0x1774bf0: 'LazyLock<StaticConfig>', 0x635de30: 'sdallocx',
}
CALLERS = {  # call site -> (edx setter, reply tag store after the call or None)
    0x2704d7b: ('movzx edx, byte ptr [rsp + 0xe]', 'mov byte ptr [rsp + 0x78], 0xf'),
    0x270551e: ('movzx edx, al', 'mov byte ptr [rsp + 0x168], 0xf'),
    0x2c710fc: ('xor edx, edx', 'mov byte ptr [rsp + 0x28], 0xf'),
    0x2c71a8d: ('xor edx, edx', 'mov byte ptr [rsp + 0x110], 0xf'),
    0x2d2fd15: ('xor edx, edx', None),
    0x2d30443: ('xor edx, edx', None),
}
ERROR_DROP = 0x2df6730
SUCCESS_SHAPES = {  # arm offset -> shape established by the arm's instructions
    0x18e: 'vec_0x70_via_0x3d72170', 0x120: 'vec_0x70_via_0x3d72990',
    0x40: 'copy_20_at_1', 0x2f: 'copy_24_at_8', 0x16e: 'nested_result_word_at_0x18',
    0x1f1: 'nested_result_unit', 0x22: 'copy_8_at_8', 0x114: 'copy_1_at_1',
    0x1dc: 'copy_32_at_1', 0x53: 'datetime_millis_and_copy_16_at_8', 0x31f: 'tag_only',
}
SUCCESS_BY_TAG = [SUCCESS_SHAPES[o] for o in (
    0x18e, 0x120, 0x40, 0x2f, 0x16e, 0x1f1, 0x22, 0x40, 0x22, 0x22, 0x114, 0x1dc, 0x2f, 0x53, 0x31f)]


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

    def u32s(self, va, n):
        return struct.unpack('<%dI' % n, self.read(va, 4 * n))

    def i32s(self, va, n):
        return struct.unpack('<%di' % n, self.read(va, 4 * n))

    def location(self, va):
        ptr = self.rel.get(va)
        need(ptr is not None, 'location %#x has no relocated file pointer' % va)
        size, line, col = struct.unpack('<QII', self.read(va + 8, 16))
        return self.read(ptr, size).decode(), line, col


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
RIP = re.compile(r'\[rip [+-] 0x[0-9a-f]+\]')


def sweep(elf, start, end):
    """Linear decode of one complete FDE body; text with absolute targets."""
    rows, at = [], start
    for ins in MD.disasm(elf.read(start, end - start), start):
        need(ins.address == at, 'decode gap at %#x' % at)
        at += ins.size
        mask = bytearray(ins.bytes)
        target = None
        text = '%s %s' % (ins.mnemonic, ins.op_str)
        if any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP for op in ins.operands):
            target = ins.address + ins.size + ins.disp
            text = RIP.sub('[%#x]' % target, text)
            mask[ins.disp_offset:ins.disp_offset + ins.disp_size] = b'\0' * ins.disp_size
        elif ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL):
            op = ins.operands[0]
            if op.type == x86.X86_OP_IMM:
                target = op.imm
                rel = target - start
                text = '%s %s' % (ins.mnemonic, ('+%#x' % rel) if 0 <= rel < end - start else '%#x' % target)
                mask[ins.imm_offset:ins.imm_offset + ins.imm_size] = b'\0' * ins.imm_size
        rows.append(dict(va=ins.address, off=ins.address - start, size=ins.size,
                         text=text.strip(), target=target, masked=bytes(mask)))
    need(at == end, 'sweep of %#x stops at %#x' % (start, at))
    return rows


def symbolic(row, start, copy):
    """Instruction text with per-copy data replaced by role names."""
    text = row['text']
    for role, va in PER_COPY[copy].items():
        text = text.replace('[%#x]' % va, '[%s]' % role)
    return text


def check_converters(elf, facts):
    bodies = {}
    for copy in COPIES:
        need(elf.fde.get(copy) == copy + SIZE, 'FDE of %#x is not %d bytes' % (copy, SIZE))
        bodies[copy] = sweep(elf, copy, copy + SIZE)
    first = bodies[COPIES[0]]
    need(len(first) == 129, 'first copy has %d instructions' % len(first))
    for copy in COPIES[1:]:
        rows = bodies[copy]
        need(len(rows) == len(first), 'instruction count differs in %#x' % copy)
        for a, b in zip(first, rows):
            need(a['off'] == b['off'] and a['masked'] == b['masked'],
                 'masked bytes differ at +%#x in %#x' % (a['off'], copy))
            need(symbolic(a, COPIES[0], COPIES[0]) == symbolic(b, copy, copy),
                 'operand differs at +%#x in %#x: %s / %s' % (a['off'], copy, a['text'], b['text']))
    # Per-copy data: same contents at different addresses.
    for copy in COPIES:
        d = PER_COPY[copy]
        need(elf.read(d['message'], len(MESSAGE)) == MESSAGE, 'panic message %#x' % copy)
        need(elf.location(d['location']) == STRING_RS,
             'string.rs location in %#x' % copy)
        # fmt::Write for String: size 0x18, align 8, three method slots that
        # bind per-unit copies. Their bodies are not compared here.
        need(elf.read(d['writer'] + 8, 16) == struct.pack('<QQ', 0x18, 8), 'String vtable size/align %#x' % copy)
        need(all(elf.rel.get(d['writer'] + 8 * i) in elf.fde for i in (0, 3, 4, 5)),
             'String vtable slots of %#x are not FDE starts' % copy)
        # &dyn Debug of the zero-sized fmt::Error passed to unwrap_failed.
        need(elf.read(d['error_vtable'] + 8, 16) == struct.pack('<QQ', 0, 1)
             and elf.rel.get(d['error_vtable'] + 0x18) in elf.fde, 'fmt::Error vtable %#x' % copy)
    # Shared slots.
    for slot, (target, _) in SLOTS.items():
        need(elf.rel.get(slot) == target, 'slot %#x does not bind %#x' % (slot, target))
    used = {r['target'] for r in first if r['target'] is not None}
    need(set(SLOTS) <= used, 'converter does not reference every shared slot')
    # Jump tables and classes.
    classes = None
    for copy in COPIES:
        table = PER_COPY[copy]['table']
        offs = [table + v - copy for v in elf.i32s(table, TAGS)]
        need(set(offs) == set(ARM), 'arms of %#x are %s' % (copy, sorted(set(offs))))
        cls = [ARM[o] for o in offs]
        need(classes is None or cls == classes, 'class table of %#x differs' % copy)
        classes = cls
    counts = {k: classes.count(k) for k in CLASS_COUNTS}
    need(counts == CLASS_COUNTS, 'class counts %s' % counts)
    lst = {r['off']: symbolic(r, COPIES[0], COPIES[0]) for r in first}
    anchors = [
        (0x0c, 'mov ebp, edx'), (0x14, 'movzx ecx, word ptr [rsi]'), (0x17, 'lea rdx, [table]'),
        (0x1e, 'movsxd rcx, dword ptr [rdx + rcx*4]'), (0x22, 'add rcx, rdx'), (0x25, 'jmp rcx'),
        (0x27, 'mov qword ptr [rsp + 0x10], 0'), (0x30, 'mov qword ptr [rsp + 0x18], 1'),
        (0x39, 'mov qword ptr [rsp + 0x20], 0'), (0x42, 'mov qword ptr [rsp + 0x38], 0x60000020'),
        (0x55, 'lea rcx, [writer]'), (0x69, 'call qword ptr [0x64e28a0]'), (0x6f, 'test al, al'),
        (0x71, 'jne +0x192'), (0x95, 'jmp +0x177'),
        (0xc8, 'lea rcx, [writer]'), (0xdc, 'call qword ptr [0x64e28a0]'), (0xe4, 'jne +0x1b9'),
        (0x108, 'test bpl, bpl'), (0x10b, 'je +0x177'), (0x10d, 'mov rdi, qword ptr [0x64e0918]'),
        (0x114, 'mov eax, dword ptr [rdi + 0x50]'), (0x117, 'test eax, eax'), (0x119, 'je +0x177'),
        (0x11b, 'jmp +0x1e0'),
        (0x120, 'mov rdi, rax'), (0x123, 'call qword ptr [0x64e5fa8]'), (0x129, 'mov dword ptr [rsp + 0x10], eax'),
        (0x137, 'mov rax, qword ptr [0x64e0270]'), (0x143, 'lea rsi, [0x449bd4]'),
        (0x154, 'call qword ptr [0x64df6e8]'), (0x169, 'mov rdi, qword ptr [0x64e0918]'),
        (0x170, 'mov eax, dword ptr [rdi + 0x50]'), (0x173, 'test eax, eax'), (0x175, 'jne +0x1e0'),
        (0x177, 'mov qword ptr [rbx], r14'), (0x17a, 'mov qword ptr [rbx + 8], r15'),
        (0x17e, 'mov qword ptr [rbx + 0x10], r12'), (0x191, 'ret'),
        (0x192, 'lea rdi, [message]'), (0x199, 'lea rcx, [error_vtable]'), (0x1a0, 'lea r8, [location]'),
        (0x1ac, 'mov esi, 0x37'), (0x1b1, 'call qword ptr [0x64df6a0]'), (0x1de, 'ud2'),
        (0x1e0, 'mov qword ptr [rsp + 0x10], rdi'), (0x1ef, 'add rdi, 0x50'),
        (0x1f3, 'lea rcx, [0x6411220]'), (0x1fa, 'lea r8, [0x6411248]'), (0x206, 'mov esi, 1'),
        (0x20b, 'call qword ptr [0x64df9f0]'), (0x211, 'jmp +0x177'), (0x245, 'call 0x63f0a50'),
    ]
    for off, text in anchors:
        need(lst.get(off) == text, 'anchor +%#x is %r, expected %r' % (off, lst.get(off), text))
    facts['converter_listing_sha256'] = hashlib.sha256(
        '\n'.join('%#05x %s' % (k, v) for k, v in sorted(lst.items())).encode()).hexdigest()
    facts['anchors'] = len(anchors)
    return classes, first


def check_code_and_lazy(elf, facts):
    need(elf.fde.get(CODE_FN) == CODE_END, 'code function FDE')
    rows = sweep(elf, CODE_FN, CODE_END)
    need([r['text'] for r in rows] == ['movzx eax, word ptr [rdi]', 'lea rcx, [%#x]' % CODE_TABLE,
                                       'mov eax, dword ptr [rcx + rax*4]', 'ret'], 'code function body')
    codes = elf.u32s(CODE_TABLE, TAGS)
    need(len(set(codes)) == TAGS, 'public codes are not unique')
    need(elf.read(TEMPLATE_VA, len(TEMPLATE)) == TEMPLATE, 'masked template')
    pieces, size = display.parse_template(display.Image(elf.data), TEMPLATE_VA)
    need(pieces == [('L', b'Unexpected error (code='), ('A',), ('L', b')')] and size == len(TEMPLATE),
         'template grammar')
    need(elf.rel.get(LAZY) == INIT, 'LazyLock initial function pointer')
    need(elf.read(LAZY + 8, 0x48) == bytes(0x48), 'LazyLock storage tail is not zero')
    need(struct.unpack('<I', elf.read(ONCE_STATE, 4))[0] == 3, 'Once state is not INCOMPLETE (3)')
    need(ONCE_STATE == LAZY + 0x50, 'Once offset')
    vt = [elf.rel.get(CLOSURE_VTABLE + 8 * i) for i in range(5)]
    need(elf.read(CLOSURE_VTABLE + 8, 16) == struct.pack('<QQ', 8, 8) and vt[3:] == [0x1774c80, 0x1774bf0],
         'closure vtable')
    need(elf.location(ONCE_LOCATION) == ONCE_RS, 'Once location')
    registry = json.loads((ROOT / 'research' / 'byte-windows.json').read_text(encoding="utf-8"))
    windows = registry['windows'] if isinstance(registry, dict) else registry
    # The index also lists shard files (research/byte-windows/*.json) holding the other windows.
    for shard in registry.get('shards', []) if isinstance(registry, dict) else []:
        windows = windows + json.loads((ROOT / shard).read_text(encoding="utf-8"))['windows']
    labels = {w.get('start'): w.get('label', '') for w in windows if isinstance(w, dict)}
    for start, word in REGISTERED.items():
        need(word in labels.get(start, ''), 'byte-windows label of %#x lacks %r' % (start, word))
    facts['public_codes'] = dict(count=TAGS, unique=len(set(codes)), min=min(codes), max=max(codes),
                                 unused_below_max=max(codes) + 1 - TAGS)
    return codes


def scan_callers(elf, facts):
    """Every rel32 call in .text to each copy. Byte-pattern sites are kept only
    when a linear sweep of the containing FDE decodes a call there."""
    text = [s for s in elf.secs if s['name'] == '.text'][0]
    blob = elf.data[text['offset']:text['offset'] + text['size']]
    sites = {copy: [] for copy in COPIES}
    for m in re.finditer(b'\xe8', blob):
        i = m.start()
        if i + 5 <= len(blob):
            target = text['address'] + i + 5 + struct.unpack_from('<i', blob, i + 1)[0]
            if target in sites:
                sites[target].append(text['address'] + i)
    starts = sorted(elf.fde)
    counts = {}
    for copy, found in sites.items():
        kept = set()
        for site in found:
            fn = max(s for s in starts if s <= site)
            if site < elf.fde[fn] and any(r['va'] == site and r['text'] == 'call %#x' % copy
                                          for r in sweep(elf, fn, elf.fde[fn])):
                kept.add(fn)
                counts.setdefault(copy, []).append(site)
        facts['call_sites_%#x' % copy] = dict(sites=len(counts.get(copy, [])), functions=len(kept))
    need(SUCCESS in {max(s for s in starts if s <= x) for x in counts.get(COPIES[1], [])},
         'success converter does not call copy 2')
    return counts[COPIES[0]]


def check_callers(elf, facts, sites=None):
    starts = sorted(elf.fde)
    rows = []
    for site in (sites if sites is not None else sorted(CALLERS)):
        fn = max(s for s in starts if s <= site)
        if site >= elf.fde[fn]:
            continue
        body = sweep(elf, fn, elf.fde[fn])
        index = {r['va']: k for k, r in enumerate(body)}
        if site not in index:
            continue
        need(body[index[site]]['text'] == 'call %#x' % COPIES[0], 'site %#x does not call the converter' % site)
        rows.append(site)
        k = index[site]
        setter, store = CALLERS.get(site, (None, None))
        need(setter is not None, 'unexpected caller %#x' % site)
        before = [r['text'] for r in body[max(0, k - 4):k] if 'edx' in r['text'].split(',')[0] or r['text'].startswith('xor edx')]
        need(before and before[-1] == setter, 'edx setter before %#x is %s' % (site, before))
        after = [r["text"] for r in body[k + 1:k + 10]]
        if store:
            need(store in after, 'reply tag store after %#x' % site)
            need(any(r == 'call %#x' % ERROR_DROP for r in after), 'error drop after %#x' % site)
        else:
            need(not any(t.endswith(', 0xf') for t in after), 'unexpected tag store after %#x' % site)
    need(sorted(rows) == sorted(CALLERS), 'caller set %s' % [hex(x) for x in rows])
    facts['callers'] = len(rows)


def check_success(elf, facts):
    need(elf.fde.get(SUCCESS) == SUCCESS_END, 'success converter FDE')
    body = sweep(elf, SUCCESS, SUCCESS_END)
    starts = {r['off'] for r in body}
    lst = {r['off']: r['text'] for r in body}
    offs = [SUCCESS_TABLE + v - SUCCESS for v in elf.i32s(SUCCESS_TABLE, SUCCESS_TAGS + 1)]
    need(all(o in starts for o in offs[:SUCCESS_TAGS]), 'success arm is not an instruction start')
    need(offs[SUCCESS_TAGS] not in starts, 'word 15 lands on an instruction start')
    need(lst[0xc] == 'movzx ebx, byte ptr [rsi]' and lst[0x12] == 'lea rcx, [%#x]' % SUCCESS_TABLE
         and lst[0x20] == 'jmp rax' and lst[0x31f] == 'mov byte ptr [rdi], bl', 'success dispatch anchors')
    shapes = [SUCCESS_SHAPES.get(o) for o in offs[:SUCCESS_TAGS]]
    need(shapes == SUCCESS_BY_TAG, 'success arm shapes %s' % shapes)
    expect = {0x22: ['mov rax, qword ptr [rsi + 8]', 'mov qword ptr [rdi + 8], rax', 'jmp +0x31f'],
              0x40: ['mov eax, dword ptr [rsi + 0x11]', 'mov dword ptr [rdi + 0x11], eax',
                     'movups xmm0, xmmword ptr [rsi + 1]', 'movups xmmword ptr [rdi + 1], xmm0', 'jmp +0x31f'],
              0x114: ['movzx eax, byte ptr [rsi + 1]', 'mov byte ptr [rdi + 1], al', 'jmp +0x31f'],
              0x16e: ['cmp word ptr [rsi + 0x10], 0x1a2', 'jne +0x20c', 'movsd xmm0, qword ptr [rsi + 0x18]',
                      'movabs r15, 0x8000000000000000', 'jmp +0x28d'],
              0x1f1: ['cmp word ptr [rsi + 0x10], 0x1a2', 'jne +0x296', 'movabs r15, 0x8000000000000000',
                      'jmp +0x30f'],
              0x28d: ['mov qword ptr [rdi + 8], r15', 'jmp +0x31b'],
              0x30f: ['mov qword ptr [rdi + 8], r15', 'movaps xmm0, xmmword ptr [rsp + 0xa0]',
                      'movups xmmword ptr [rdi + 0x10], xmm0'],
              0x31f: ['mov byte ptr [rdi], bl', 'mov rax, rdi']}
    order = sorted(lst)
    for off, seq in expect.items():
        k = order.index(off)
        need([lst[o] for o in order[k:k + len(seq)]] == seq, 'success arm +%#x' % off)
    calls = [r['text'] for r in body if r['text'].startswith('call')]
    need(calls.count('call %#x' % COPIES[1]) == 2 and 'call 0x3d72170' in calls and 'call 0x3d72990' in calls,
         'success converter callees')
    need(sum(1 for r in body if r['text'] == 'movzx edx, dl') == 2, 'flag forwarded to the nested error copy')
    need(any(r['text'] == 'imul rdx, rdx, 0x15180' for r in body) and
         any(r['text'] == 'cmovg rax, rcx' for r in body), 'millisecond conversion')
    facts['success_tags'] = SUCCESS_TAGS
    return [(tag, SUCCESS + o, SUCCESS_SHAPES[o]) for tag, o in enumerate(offs[:SUCCESS_TAGS])]


def derive(data, base=None, render=True):
    if base is None:
        need(hashlib.sha256(data).hexdigest() == PIN, 'input is not node #115')
    elf = Elf(data, base)
    facts = {}
    classes, _ = check_converters(elf, facts)
    codes = check_code_and_lazy(elf, facts)
    check_callers(elf, facts, scan_callers(elf, facts) if base is None else None)
    success = check_success(elf, facts)
    if not render:
        return elf, facts
    img = display.Image(data)
    rows = display.build_model(img)
    lines = ['tag\tclass\tpublic_code\ttext']
    for tag in range(TAGS):
        text = display.display_text(img, rows, tag).decode()
        need('\t' not in text and '\n' not in text, 'text separator in tag %d' % tag)
        lines.append('%d\t%s\t%d\t%s' % (tag, classes[tag], codes[tag], text))
    files = {'classes.tsv': '\n'.join(lines) + '\n',
             'success-arms.tsv': 'tag\tarm_va\tshape\n' + ''.join(
                 '%d\t%#x\t%s\n' % row for row in success)}
    facts['classes'] = {k: classes.count(k) for k in CLASS_COUNTS}
    return elf, files, facts


def corrupt(elf, va, new):
    o = elf.off(va)
    out = bytearray(elf.data)
    out[o:o + len(new)] = new
    return bytes(out)


def controls(elf):
    data = elf.data
    def entry(copy, tag, arm_off):
        table = PER_COPY[copy]['table']
        return table + 4 * tag, struct.pack('<i', copy + arm_off - table)
    cases = [
        ('copy 2 reclassifies tag 0xa6 as flagged', *entry(COPIES[1], 0xa6, 0x9a)),
        ('copy 3 reclassifies tag 0x158 as plain', *entry(COPIES[2], 0x158, 0x27)),
        ('copy 1 unmasks tag 0x81', *entry(COPIES[0], 0x81, 0x27)),
        ('arm table points into the store block', *entry(COPIES[0], 0, STORE)),
        ('two public codes collide', CODE_TABLE + 4 * 0x81, struct.pack('<I', elf.u32s(CODE_TABLE, 1)[0])),
        ('masked template text', TEMPLATE_VA + 1, b'u'),
        ('masked template hole', TEMPLATE_VA + 24, b'\x01'),
        ('flag test removed', COPIES[0] + 0x108, b'\x84\xc0\x90'),
        ('once state offset', COPIES[1] + 0x114 + 2, b'\x48'),
        ('code function widened to a byte index', CODE_FN, b'\x0f\xb6\x07'),
        ('Display slot rebound', 0x64e28a0, b'\x90'),
        ('lazy initial state', ONCE_STATE, b'\x00'),
        ('panic location column', PER_COPY[COPIES[2]]['location'] + 20, b'\x0f'),
        ('caller flag source', 0x2c710fa, b'\x31\xc9'),
        ('success tag 14 arm', SUCCESS_TABLE + 4 * 14, struct.pack('<i', SUCCESS + 0x22 - SUCCESS_TABLE)),
        ('success word 15 made an arm', SUCCESS_TABLE + 4 * 15, struct.pack('<i', SUCCESS + 0x31f - SUCCESS_TABLE)),
    ]
    results = []
    for name, va, new in cases:
        if va == 0x64e28a0:
            # Relocation addends live in .rela.dyn; corrupt the RELATIVE addend instead.
            rela = [s for s in elf.all if s['name'] == '.rela.dyn'][0]
            out = bytearray(data)
            for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
                if struct.unpack_from('<Q', data, at)[0] == va:
                    struct.pack_into('<q', out, at + 16, 0x46ef720)
            mutant = bytes(out)
        else:
            mutant = corrupt(elf, va, new)
        try:
            derive(mutant, base=elf, render=False)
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
    for name, text in files.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        else:
            need(path.read_text(encoding="utf-8") == text, '%s differs from the derived table' % name)
    ctl = controls(elf)
    log = ['input %s %s' % (BINARY.relative_to(ROOT), PIN)]
    log += ['%s: %s' % (k, json.dumps(v, sort_keys=True)) for k, v in sorted(facts.items())]
    log += ['control %-45s %s' % row for row in ctl]
    accepted = [n for n, r in ctl if r == 'ACCEPTED']
    log.append('controls %d rejected %d accepted' % (len(ctl) - len(accepted), len(accepted)))
    print('\n'.join(log))
    if accepted:
        raise SystemExit('corruption accepted: %s' % accepted)


if __name__ == '__main__':
    main()
