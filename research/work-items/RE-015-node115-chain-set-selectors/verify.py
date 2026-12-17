#!/usr/bin/env python3
"""RE-015: node #115 chain-indexed address-set selectors, their five lazy statics and every static reference.

Static only. The pinned artifact is authenticated by SHA-256 before any parsing; nothing is executed or
emulated. Instruction facts are decoded with Capstone; references come from a complete .text displacement
scan confirmed by decoding each containing FDE. Default mode regenerates every record and compares it with
records.json, then runs the corruption controls. --write rewrites records.json.
"""
import argparse
import bisect
import hashlib
import json
import platform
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

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
RELATIVE = 8

SEL_A, SEL_A_END = 0x46f3fc0, 0x46f40b0
SEL_B, SEL_B_END = 0x46f40b0, 0x46f411d
SLOT_A, SLOT_B = 0x64e5be8, 0x64e7e80
JUMP_TABLE = 0x7d92d4
ONCE_SLOT, ONCE_FN = 0x64df9f0, 0x5c87d50
ONCE_VTABLE, ONCE_LOCATION = 0x6493680, 0x64936a8
PANIC_SLOT, PANIC_FN = 0x64df6b8, 0x1680e80
MEMCMP_SLOT = 0x64dfb50
STATICS_LO, STATICS_HI = 0x64fdb30, 0x64fdbd0
RODATA_LO, RODATA_HI = 0x7db80a, 0x7db8e6

# payload -> (initializer, selected-by description)
STATICS = {
    0x64fdb30: (0x46e83c0, 'selector A tag 3; source of the tag-3 wrapper set'),
    0x64fdb50: (0x46e7ff0, 'selector A tag 1'),
    0x64fdb70: (0x46e87c0, 'selector A tag 2'),
    0x64fdb90: (0x46e7ec0, 'selector B tag 3 (and five inlined copies)'),
    0x64fdbb0: (0x46e8b90, 'inline gate: byte [rbx+0x72] == 3 at 0x2aeb90a and 0x2cb6f2a'),
}
INSERT_HELPERS = {0x37090e0, 0x370bed0}

SANDBOX_TAG1 = ['7db9972a235370a311d0ae3dfc545a954c786599', 'a40cf273de4f77278b911dd4c6a023d60647d979',
                'a89a7f8ab7bcf9c57542e22dc0e4b768b0101762', 'f027b2abfa8de836d8cdcce22af88bb8aacef849']
TESTNET_TAG2 = ['172054cfc01b32effe0bf6af7a15b36e1ad730b3', '3c83a5cae32a05e88ca6a0350edb540194851a76',
                '4dbf394da4b348b88e8090d22051af83e4cbaef4', '946bf3135c7d15e4462b510f74b6e304aabb5b21']
MAINNET_TAG3 = ['5ac99df645f3414876c816caa18b2d234024b487', '80f0cd23da5bf3a0101110cfd0f89c8a69a1384d',
                'a82fe73bbd768bc15d1ef2f6142a21ff8bd762ad', 'df35aee8ef5658686142acd1e5ab5dbcdf8c51e8']
WRAPPER_EXTRA = '66be52ec79f829cc88e5778a255e2cb9492798fd'
GATED_EXTRA = '5795ab6e71ecbefa255fc4728cc34893ba992d44'

# (va, normalized instruction text); rip-relative operands are shown as absolute [0x...] targets.
FACTS = {
    'selector_a': [
        (0x46f3fc5, 'movzx eax, dil'), (0x46f3fc9, 'lea rcx, [0x7d92d4]'),
        (0x46f3fd0, 'movsxd rax, dword ptr [rcx + rax*4]'), (0x46f3fd7, 'jmp rax'),
        (0x46f3fd9, 'mov eax, dword ptr [0x64fdb68]'), (0x46f3fe1, 'jne 0x46f4053'), (0x46f3fe3, 'lea rax, [0x64fdb50]'),
        (0x46f3ff0, 'mov eax, dword ptr [0x64fdb48]'), (0x46f3ff8, 'jne 0x46f4037'), (0x46f3ffa, 'lea rax, [0x64fdb30]'),
        (0x46f4007, 'mov eax, dword ptr [0x64fdb88]'), (0x46f400f, 'jne 0x46f406f'), (0x46f4011, 'lea rax, [0x64fdb70]'),
        (0x46f401e, 'lea rdi, [0x7de6a6]'), (0x46f4025, 'lea rdx, [0x6493830]'), (0x46f402c, 'mov esi, 0x1b'),
        (0x46f4031, 'call qword ptr [0x64df6b8]'),
        (0x46f4037, 'lea rbx, [0x64fdb30]'), (0x46f404a, 'lea rdi, [0x64fdb48]'),
        (0x46f4053, 'lea rbx, [0x64fdb50]'), (0x46f4066, 'lea rdi, [0x64fdb68]'),
        (0x46f406f, 'lea rbx, [0x64fdb70]'), (0x46f4082, 'lea rdi, [0x64fdb88]'),
        (0x46f4089, 'lea rcx, [0x6493680]'), (0x46f4090, 'lea r8, [0x64936a8]'), (0x46f409c, 'mov esi, 1'),
        (0x46f40a1, 'call qword ptr [0x64df9f0]'), (0x46f40a7, 'mov rax, rbx'),
    ],
    'selector_b': [
        (0x46f40b0, 'cmp dil, 3'), (0x46f40b4, 'jne 0x46f40c8'), (0x46f40b6, 'mov eax, dword ptr [0x64fdba8]'),
        (0x46f40be, 'jne 0x46f40d2'), (0x46f40c0, 'lea rax, [0x64fdb90]'), (0x46f40c7, 'ret'),
        (0x46f40c8, 'movzx edi, dil'), (0x46f40cc, 'jmp qword ptr [0x64e5be8]'),
        (0x46f40d6, 'lea rax, [0x64fdb90]'), (0x46f40ec, 'lea rdi, [0x64fdba8]'), (0x46f40f3, 'lea rcx, [0x6493680]'),
        (0x46f40fa, 'lea r8, [0x64936a8]'), (0x46f4106, 'mov esi, 1'), (0x46f410b, 'call qword ptr [0x64df9f0]'),
        (0x46f4115, 'lea rax, [0x64fdb90]'),
    ],
    'wrapper_initializer': [
        (0x46e7ec8, 'mov eax, dword ptr [0x64fdb48]'), (0x46e7ed0, 'jne 0x46e7f09'),
        (0x46e7ed2, 'cmp qword ptr [0x64fdb40], 0'), (0x46e7eda, 'je 0x46e7f4e'),
        (0x46e7edc, 'mov rsi, qword ptr [0x64fdb30]'), (0x46e7eec, 'mov rdx, qword ptr [0x64fdb38]'),
        (0x46e7ef8, 'call 0x391c6a0'), (0x46e7f09, 'lea rax, [0x64fdb30]'), (0x46e7f1f, 'lea rdi, [0x64fdb48]'),
        (0x46e7f26, 'lea rcx, [0x6493680]'), (0x46e7f3e, 'call qword ptr [0x64df9f0]'),
        (0x46e7f99, 'mov byte ptr [rsp + 0x58], 1'), (0x46e7f9e, 'movups xmm0, xmmword ptr [0x7db8d2]'),
        (0x46e7fa5, 'movups xmmword ptr [rsp + 0x59], xmm0'), (0x46e7faa, 'mov dword ptr [rsp + 0x69], 0xfd982749'),
        (0x46e7fb2, 'lea rsi, [rsp + 0x10]'), (0x46e7fb7, 'mov rdi, rbx'), (0x46e7fba, 'call 0x451de70'),
    ],
    'inline_b_gates': [
        (0x2cbfd6c, 'movzx eax, byte ptr [r13 + 0xb9a]'), (0x2cbfd74, 'cmp al, 3'), (0x2cbfd76, 'jne 0x2cbfd8f'),
        (0x2cbfd78, 'mov eax, dword ptr [0x64fdba8]'), (0x2cbfd86, 'lea rax, [0x64fdb90]'),
        (0x2cbfd8f, 'movzx edi, al'), (0x2cbfd92, 'call qword ptr [0x64e5be8]'),
        (0x3c35a2e, 'cmp sil, 3'), (0x3c35a36, 'jne 0x3c35a53'), (0x3c35a38, 'mov eax, dword ptr [0x64fdba8]'),
        (0x3c35a42, 'lea rax, [0x64fdb90]'), (0x3c35a53, 'movzx edi, sil'), (0x3c35a57, 'call qword ptr [0x64e5be8]'),
        (0x3c377c7, 'cmp sil, 3'), (0x3c377cb, 'jne 0x3c377f1'), (0x3c377cd, 'mov eax, dword ptr [0x64fdba8]'),
        (0x3c377db, 'lea rax, [0x64fdb90]'), (0x3c377f1, 'movzx edi, sil'), (0x3c377f5, 'call qword ptr [0x64e5be8]'),
        (0x4224b4e, 'cmp bpl, 3'), (0x4224b5a, 'jne 0x4224ba9'), (0x4224b5c, 'mov eax, dword ptr [0x64fdba8]'),
        (0x4224b62, 'lea rbx, [0x64fdb90]'), (0x4224ba9, 'movzx edi, bpl'), (0x4224bad, 'call qword ptr [0x64e5be8]'),
        (0x4224ca0, 'cmp bpl, 3'), (0x4224cac, 'jne 0x4224cc5'), (0x4224cae, 'mov eax, dword ptr [0x64fdba8]'),
        (0x4224cbc, 'lea rax, [0x64fdb90]'), (0x4224cc5, 'movzx edi, bpl'), (0x4224cc9, 'call qword ptr [0x64e5be8]'),
    ],
    'gated_static_reads': [
        (0x2aeb90a, 'cmp byte ptr [rbx + 0x72], 3'), (0x2aeb90e, 'jne 0x2aebaae'),
        (0x2aeb919, 'mov eax, dword ptr [0x64fdbc8]'), (0x2aeb921, 'jne 0x2aee7a9'),
        (0x2aeb936, 'mov rax, qword ptr [0x64fdbb0]'), (0x2aeb93f, 'mov rcx, qword ptr [0x64fdbb8]'),
        (0x2aeb951, 'mov rsi, qword ptr [0x64fdbc0]'), (0x2aeb9b3, 'call 0x2387b20'),
        (0x2cb6f2a, 'cmp byte ptr [rbx + 0x72], 3'), (0x2cb6f2e, 'jne 0x2cb70ce'),
        (0x2cb6f39, 'mov eax, dword ptr [0x64fdbc8]'), (0x2cb6f41, 'jne 0x2cb9d0e'),
        (0x2cb6f56, 'mov rax, qword ptr [0x64fdbb0]'), (0x2cb6f5f, 'mov rcx, qword ptr [0x64fdbb8]'),
        (0x2cb6f71, 'mov rsi, qword ptr [0x64fdbc0]'), (0x2cb6fd3, 'call 0x2387b20'),
    ],
    'chain_field_store': [
        (0x2fc2869, 'movzx esi, byte ptr [rax]'), (0x2fc2870, 'lea rdi, [rsp + 0x330]'), (0x2fc2878, 'call 0x467f840'),
        (0x2fc287d, 'movzx eax, byte ptr [rsp + 0x330]'), (0x2fc2885, 'movzx ecx, byte ptr [rsp + 0x331]'),
        (0x2fc288d, 'mov byte ptr [rsp + 7], cl'), (0x2fc2891, 'cmp al, 9'), (0x2fc2893, 'jne 0x2fc2980'),
        (0x2fc32a8, 'movzx eax, byte ptr [rsp + 7]'), (0x2fc32ad, 'mov byte ptr [rbx + 0xb9a], al'),
        (0x467f848, 'movzx eax, sil'), (0x467f84c, 'mov qword ptr [rsp + 0x40], rax'),
        (0x467f851, 'mov byte ptr [rsp + 0x38], 1'), (0x467f856, 'lea rax, [rsp + 7]'),
        (0x467f860, 'lea rax, [0x6491330]'), (0x467f898, 'lea rsi, [0x44f07a]'), (0x467f8a4, 'call 0x3046740'),
        (0x46ddb5b, 'lea rsi, [0x482104]'), (0x46ddb62, 'mov edx, 0xa'), (0x46ddb67, 'jmp rax'),
    ],
}

EXPECTED_FDES = {
    'selector_a': (SEL_A, SEL_A_END), 'selector_b': (SEL_B, SEL_B_END), 'wrapper_initializer': (0x46e7ec0, 0x46e7fd5),
    'tag3_initializer': (0x46e83c0, 0x46e8788), 'tag1_initializer': (0x46e7ff0, 0x46e83b8),
    'tag2_initializer': (0x46e87c0, 0x46e8b88), 'gated_initializer': (0x46e8b90, 0x46e90c7),
    'chain_field_visit_seq': (0x2fc21d0, 0x2fc35b6), 'chain_visit_u8_error': (0x467f840, 0x467f8b2),
    'chain_expecting': (0x46ddb50, 0x46ddb69),
}


class Image:
    def __init__(self, data, check_digest=True):
        if check_digest and hashlib.sha256(data).hexdigest() != SHA:
            raise ValueError('target digest mismatch')
        self.data = data
        self.secs = sections(data)
        self.text = next(s for s in self.secs if s['name'] == '.text')
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self._rel = None
        self._fdes = None

    def off(self, va):
        for s in self.secs:
            if s['type'] != 8 and s['address'] and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise ValueError(f'{va:#x} is not file-backed')

    def section_of(self, va):
        return next((s['name'] for s in self.secs if s['address'] and s['address'] <= va < s['address'] + s['size']), None)

    def read(self, va, n):
        o = self.off(va)
        return self.data[o:o + n]

    @property
    def relocs(self):
        if self._rel is None:
            sec = next(s for s in self.secs if s['name'] == '.rela.dyn')
            rows = {}
            for i in range(sec['size'] // 24):
                o, info, add = struct.unpack_from('<QQq', self.data, sec['offset'] + 24 * i)
                if o in rows:
                    raise ValueError(f'duplicate relocation offset {o:#x}')
                rows[o] = (info & 0xffffffff, info >> 32, add)
            self._rel = rows
        return self._rel

    def relative(self, va):
        t, sym, add = self.relocs[va]
        if t != RELATIVE or sym:
            raise ValueError(f'{va:#x} is not R_X86_64_RELATIVE')
        return add

    @property
    def fdes(self):
        if self._fdes is None:
            summary, ordered, _ = fde_extents(self.data)
            if summary['starts_inside_earlier_extent'] or summary['duplicate_start']:
                raise ValueError('overlapping FDE extents; unique containment would not hold')
            rows = [(f['start'], f['end']) for f in ordered if f['section'] == '.text']
            self._fdes = (rows, [r[0] for r in rows], summary['fde_records'])
        return self._fdes

    def fde_of(self, va):
        rows, starts, _ = self.fdes
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and rows[i][0] <= va < rows[i][1]:
            return rows[i]
        return None

    def decode(self, start, end):
        o = self.text['offset'] + start - self.text['address']
        return list(self.md.disasm(self.data[o:o + end - start], start))

    def insn(self, va):
        o = self.off(va)
        got = next(self.md.disasm(self.data[o:o + 16], va), None)
        if got is None:
            raise ValueError(f'{va:#x}: undecodable')
        return got


def norm(i):
    text = f'{i.mnemonic} {i.op_str}'.strip()
    for op in i.operands:
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            target = i.address + i.size + op.mem.disp
            d = op.mem.disp
            text = text.replace(f'[rip + {d:#x}]' if d >= 0 else f'[rip - {-d:#x}]', f'[{target:#x}]')
    return text


def refs(i):
    out = []
    for op in i.operands:
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
            out.append((i.address + i.size + op.mem.disp, bool(op.access & capstone.CS_AC_WRITE)))
        elif op.type == x86.X86_OP_IMM and (i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL)):
            out.append((op.imm, False))
    return out


def check_facts(img, name):
    for va, want in FACTS[name]:
        got = norm(img.insn(va))
        if got != want:
            raise ValueError(f'{name} {va:#x}: {got!r} != {want!r}')
    return len(FACTS[name])


def scan_rel32(img, lo, hi, slack=8):
    """Every .text position p whose signed dword satisfies lo-slack <= p+4+disp < hi+slack (pure stdlib)."""
    t = img.data[img.text['offset']:img.text['offset'] + img.text['size']]
    base, n, out = img.text['address'], len(t), []
    for w0 in range(0, n - 3, 1 << 16):
        w1 = min(n - 3, w0 + (1 << 16))
        dmin = max(lo - slack - 4 - (base + w1 - 1), -(1 << 31))
        dmax = min(hi + slack - 4 - (base + w0), 1 << 31)
        if dmax <= dmin:
            continue
        for h in range(dmin >> 16, ((dmax - 1) >> 16) + 1):
            pat = struct.pack('<H', h & 0xffff)
            q = t.find(pat, w0 + 2, w1 + 3)
            while q >= 0:
                p = q - 2
                disp = struct.unpack_from('<i', t, p)[0]
                if lo - slack <= base + p + 4 + disp < hi + slack:
                    out.append(base + p)
                q = t.find(pat, q + 1, w1 + 3)
    return sorted(set(out))


def census(img, lo, hi):
    """Confirm scan candidates by decoding their containing FDEs. Returns rows and completeness counters."""
    cands = scan_rel32(img, lo, hi)
    byfde, orphans = {}, []
    for p in cands:
        f = img.fde_of(p)
        (byfde.setdefault(f, []) if f else orphans).append(p)
    rows, uncovered = {}, []
    for (s, e), ps in sorted(byfde.items()):
        insns = img.decode(s, e)
        spans = [(i.address, i.address + i.size) for i in insns]
        starts = [a for a, _ in spans]
        for i in insns:
            for tgt, write in refs(i):
                if lo <= tgt < hi:
                    rows[i.address] = {'va': hex(i.address), 'fde': [hex(s), hex(e)], 'target': hex(tgt),
                                       'write': write, 'text': norm(i)}
        for p in ps:
            k = bisect.bisect_right(starts, p) - 1
            if k < 0 or not spans[k][0] <= p < spans[k][1]:
                uncovered.append(hex(p))
    return {'candidates': len(cands), 'fdes_decoded': len(byfde), 'candidates_without_fde': [hex(p) for p in orphans],
            'candidates_not_covered_by_decoded_instruction': uncovered,
            'references': [rows[k] for k in sorted(rows)]}


def disp_stores(img, disp):
    """Instructions in decoded FDEs that write a non-RIP memory operand with displacement disp."""
    t = img.data[img.text['offset']:img.text['offset'] + img.text['size']]
    pat, base = struct.pack('<i', disp), img.text['address']
    cands, q = [], t.find(pat)
    while q >= 0:
        cands.append(base + q)
        q = t.find(pat, q + 1)
    fdes = sorted({img.fde_of(p) for p in cands} - {None})
    orphans = [hex(p) for p in cands if img.fde_of(p) is None]
    rows = []
    for s, e in fdes:
        for i in img.decode(s, e):
            for op in i.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base != x86.X86_REG_RIP and op.mem.disp == disp \
                        and op.access & capstone.CS_AC_WRITE:
                    rows.append({'va': hex(i.address), 'fde': [hex(s), hex(e)], 'size': op.size, 'text': norm(i)})
    return {'candidates': len(cands), 'fdes_decoded': len(fdes), 'candidates_without_fde': orphans, 'stores': rows}


def jump_table(img):
    rows = []
    for tag in range(4):
        word = struct.unpack('<i', img.read(JUMP_TABLE + 4 * tag, 4))[0]
        rows.append({'tag': tag, 'word': word, 'arm': hex(JUMP_TABLE + word)})
    arms = [int(r['arm'], 16) for r in rows]
    if arms != [0x46f401e, 0x46f3fd9, 0x46f4007, 0x46f3ff0]:
        raise ValueError(f'jump table arms {[hex(a) for a in arms]}')
    insns = img.decode(SEL_A, SEL_A_END)
    if not all(any(i.address == a for i in insns) for a in arms):
        raise ValueError('jump-table arm is not an instruction start')
    return rows


def panic_arm(img):
    esi = 0x1b
    length = esi >> 1
    msg = img.read(0x7de6a6, length)
    if esi & 1 != 1 or msg != b'invalid chain':
        raise ValueError(f'panic text {msg!r}')
    loc = img.read(0x6493830, 24)
    file_va = img.relative(0x6493830)
    flen, line, col = struct.unpack_from('<QII', loc, 8)
    fname = img.read(file_va, flen)
    if (fname, line, col) != (b'l1/src/chain_ext.rs', 109, 29):
        raise ValueError(f'location {fname!r}:{line}:{col}')
    if img.relative(PANIC_SLOT) != PANIC_FN:
        raise ValueError('panic slot target')
    # Encoding control: two unrelated panic_fmt call sites carry (length << 1) | 1 for known texts.
    controls = []
    for site, lea, want in ((0x141e297, None, b'capacity overflow'), (0x14268d6, None, b'attempt to divide by zero')):
        insns = img.decode(site - 24, site + 6)
        call = next(i for i in insns if i.address == site)
        if norm(call) != f'call qword ptr [{PANIC_SLOT:#x}]':
            raise ValueError(f'{site:#x} is not a panic_fmt call')
        imm = next(i.operands[1].imm for i in insns if i.address < site and norm(i).startswith('mov esi, '))
        ptr = next(i.address + i.size + i.operands[1].mem.disp for i in insns
                   if i.address < site and i.mnemonic == 'lea' and i.op_str.startswith('rdi, [rip'))
        if imm & 1 != 1 or img.read(ptr, imm >> 1) != want:
            raise ValueError(f'{site:#x}: encoding control failed')
        controls.append({'call': hex(site), 'esi': hex(imm), 'text': want.decode()})
    return {'message_va': '0x7de6a6', 'esi': hex(esi), 'decoded_length': length, 'message': msg.decode(),
            'location_va': '0x6493830', 'file_va': hex(file_va), 'file': fname.decode(), 'line': line, 'column': col,
            'callee_slot': hex(PANIC_SLOT), 'callee': hex(PANIC_FN), 'encoding_controls': controls}


def once_descriptor(img):
    vt = img.read(ONCE_VTABLE, 0x28)
    drop, size, align = struct.unpack_from('<QQQ', vt, 0)
    call_once, call_mut = img.relative(ONCE_VTABLE + 0x18), img.relative(ONCE_VTABLE + 0x20)
    if ONCE_VTABLE in img.relocs or (drop, size, align) != (0, 8, 8):
        raise ValueError('closure vtable header')
    loc_file = img.relative(ONCE_LOCATION)
    flen, line, col = struct.unpack_from('<QII', img.read(ONCE_LOCATION, 24), 8)
    path = img.read(loc_file, flen).decode()
    if img.relative(ONCE_SLOT) != ONCE_FN or not path.endswith('library/std/src/sync/once.rs') or (line, col) != (219, 20):
        raise ValueError('once descriptor')
    return {'once_slot': hex(ONCE_SLOT), 'once_fn': hex(ONCE_FN), 'closure_vtable': hex(ONCE_VTABLE),
            'vtable_drop_size_align': [drop, size, align], 'call_once': hex(call_once), 'call_mut': hex(call_mut),
            'location': f'{path}:{line}:{col}', 'ignore_poisoning_esi': 1}


def init_keys(img, start, end):
    """Linear walk: 20-byte keys handed to insertion helpers and .rodata keys compared through memcmp."""
    stack, regs, out = {}, {}, []
    for i in img.decode(start, end):
        ops, m = i.operands, i.mnemonic
        if m == 'movabs' and ops[0].type == x86.X86_OP_REG:
            regs[ops[0].reg] = ops[1].imm & (2**64 - 1)
        elif m == 'mov' and ops[0].type == x86.X86_OP_MEM and ops[0].mem.base == x86.X86_REG_RSP and not ops[0].mem.index:
            d, size = ops[0].mem.disp, ops[0].size
            if ops[1].type == x86.X86_OP_IMM:
                stack[d] = (ops[1].imm & (2**(8 * size) - 1)).to_bytes(size, 'little')
            elif ops[1].type == x86.X86_OP_REG and size == 8 and isinstance(regs.get(ops[1].reg), int):
                stack[d] = regs[ops[1].reg].to_bytes(8, 'little')
            else:
                stack.pop(d, None)
        elif m == 'lea' and ops[1].type == x86.X86_OP_MEM and ops[1].mem.base in (x86.X86_REG_RSP, x86.X86_REG_RIP):
            rip = ops[1].mem.base == x86.X86_REG_RIP
            regs[ops[0].reg] = ('rip', i.address + i.size + ops[1].mem.disp) if rip else ('rsp', ops[1].mem.disp)
        elif m == 'mov' and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_REG and ops[1].reg in regs:
            regs[ops[0].reg] = regs[ops[1].reg]
        elif m == 'mov' and ops[0].type == x86.X86_OP_REG and ops[1].type == x86.X86_OP_MEM \
                and ops[1].mem.base == x86.X86_REG_RIP:
            regs[ops[0].reg] = ('slot', i.address + i.size + ops[1].mem.disp)
        elif m == 'call' and ops[0].type == x86.X86_OP_IMM and ops[0].imm in INSERT_HELPERS:
            rsi = regs.get(x86.X86_REG_RSI)
            if not (isinstance(rsi, tuple) and rsi[0] == 'rsp'):
                raise ValueError(f'{i.address:#x}: entry pointer not tracked')
            b = rsi[1] + 0x20
            key = stack[b] + stack[b + 8] + stack[b + 16][:4]
            out.append({'kind': 'insert', 'call': hex(i.address), 'helper': hex(ops[0].imm), 'key': key.hex()})
        elif m == 'call' and ops[0].type == x86.X86_OP_REG and regs.get(ops[0].reg) == ('slot', MEMCMP_SLOT):
            rdi = regs.get(x86.X86_REG_RDI)
            if not (isinstance(rdi, tuple) and rdi[0] == 'rip'):
                raise ValueError(f'{i.address:#x}: compared key not rip-relative')
            out.append({'kind': 'search', 'call': hex(i.address), 'rodata': hex(rdi[1]),
                        'key': img.read(rdi[1], 20).hex()})
    return out


def statics(img):
    rows = []
    for k, payload in enumerate(range(STATICS_LO, STATICS_HI, 0x20)):
        init, selected = STATICS[payload]
        raw = img.read(payload, 0x20)
        if img.section_of(payload) != '.data' or raw[:24] != bytes(24) or raw[24:] != struct.pack('<II', 3, 0):
            raise ValueError(f'{payload:#x}: file-backed bytes {raw.hex()}')
        if img.relative(payload) != init or any(payload + o in img.relocs for o in range(8, 0x20, 8)):
            raise ValueError(f'{payload:#x}: relocation')
        if img.fde_of(init)[0] != init:
            raise ValueError(f'{init:#x} is not an FDE start')
        rows.append({'payload': hex(payload), 'state': hex(payload + 0x18), 'section': '.data',
                     'file_bytes': raw.hex(), 'relative_initializer': hex(init),
                     'initializer_fde': [hex(x) for x in img.fde_of(init)], 'selected_by': selected})
    return rows


def sets(img):
    seq = {name: init_keys(img, *EXPECTED_FDES[name]) for name in
           ('tag1_initializer', 'tag2_initializer', 'tag3_initializer', 'gated_initializer')}
    want = {'tag1_initializer': SANDBOX_TAG1, 'tag2_initializer': TESTNET_TAG2, 'tag3_initializer': MAINNET_TAG3}
    for name, keys in want.items():
        ins = [r['key'] for r in seq[name] if r['kind'] == 'insert']
        found = [r['key'] for r in seq[name] if r['kind'] == 'search']
        if ins != keys or found != keys[1:]:
            raise ValueError(f'{name}: inserted {ins} searched {found}')
    g = seq['gated_initializer']
    if [r['key'] for r in g if r['kind'] == 'insert'] != [GATED_EXTRA] + MAINNET_TAG3 or \
            [r['key'] for r in g if r['kind'] == 'search'] != MAINNET_TAG3:
        raise ValueError('gated initializer keys')
    extra = img.read(0x7db8d2, 16) + struct.pack('<I', 0xfd982749)
    if extra.hex() != WRAPPER_EXTRA or img.read(0x7db8d2, 20) != extra:
        raise ValueError('wrapper extra key')
    return {'sequences': seq, 'wrapper_extra_key': {'rodata16': '0x7db8d2', 'imm32': '0xfd982749', 'key': extra.hex()},
            'contents': {'0x64fdb50': sorted(SANDBOX_TAG1), '0x64fdb70': sorted(TESTNET_TAG2),
                         '0x64fdb30': sorted(MAINNET_TAG3), '0x64fdb90': sorted(MAINNET_TAG3 + [WRAPPER_EXTRA]),
                         '0x64fdbb0': sorted(MAINNET_TAG3 + [GATED_EXTRA])}}


FAMILIES = [('di', 'dil edi rdi'), ('si', 'sil esi rsi'), ('a', 'al eax rax'), ('b', 'bl ebx rbx'),
            ('c', 'cl ecx rcx'), ('d', 'dl edx rdx'), ('bp', 'bpl ebp rbp')] + \
           [(f'r{n}', f'r{n}b r{n}d r{n}w r{n}') for n in range(8, 16)]
FAMILY = {name: fam for fam, names in FAMILIES for name in names.split()}


def chain_source(img, call_va):
    """Walk back from a selector call through register moves inside one basic block (stopping at any direct
    branch target) to the instruction that defines the tag byte."""
    s, e = img.fde_of(call_va)
    insns = img.decode(s, e)
    targets = {op.imm for i in insns if i.group(capstone.CS_GRP_JUMP) for op in i.operands
               if op.type == x86.X86_OP_IMM}
    k = next(n for n, i in enumerate(insns) if i.address == call_va)
    want, hops = 'di', []
    while k > 0 and len(hops) < 3:
        if insns[k].address in targets and insns[k].address != call_va:
            hops.append({'va': hex(insns[k].address), 'text': 'block entry (direct branch target)'})
            break
        k -= 1
        i = insns[k]
        ops = i.operands
        if not ops or ops[0].type != x86.X86_OP_REG or not ops[0].access & capstone.CS_AC_WRITE or \
                FAMILY.get(img.md.reg_name(ops[0].reg)) != want:
            continue
        hops.append({'va': hex(i.address), 'text': norm(i)})
        if i.mnemonic in ('mov', 'movzx') and len(ops) == 2 and ops[1].type == x86.X86_OP_REG and \
                FAMILY.get(img.md.reg_name(ops[1].reg)):
            want = FAMILY[img.md.reg_name(ops[1].reg)]
            continue
        if i.mnemonic == 'movzx' and len(ops) == 2 and ops[1].type == x86.X86_OP_MEM and not ops[1].mem.disp \
                and not ops[1].mem.index and FAMILY.get(img.md.reg_name(ops[1].mem.base)):
            want = FAMILY[img.md.reg_name(ops[1].mem.base)]  # byte read through a pointer: find its lea
            continue
        break
    return hops


def classify(hops):
    last = hops[-1]['text'] if hops else ''
    for key in ('0xb9a', '0x170a', '0x556'):
        if f'+ {key}]' in last:
            return f'byte field +{key}'
    if '[rsp' in last:
        return 'stack byte'
    if last.startswith('block entry'):
        return 'register at block entry'
    return 'register (incoming or computed)'


def build(img):
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': SHA, 'bytes': len(img.data)},
           'coordinates': 'ELF virtual addresses; file offset = VA - 0x1000 (.text), VA (.rodata), VA - 0x2000 '
                          '(.data.rel.ro/.got), VA - 0x3000 (.data)'}
    fdes = {}
    for name, (s, e) in EXPECTED_FDES.items():
        if img.fde_of(s) != (s, e):
            raise ValueError(f'{name}: FDE {img.fde_of(s)}')
        fdes[name] = [hex(s), hex(e), e - s]
    rec['fde_extents'] = fdes
    rec['instruction_facts'] = {name: check_facts(img, name) for name in FACTS}
    rec['selector_a'] = {'jump_table': hex(JUMP_TABLE), 'entries': jump_table(img), 'panic_arm': panic_arm(img),
                         'arms': {'1': {'state': '0x64fdb68', 'payload': '0x64fdb50'},
                                  '2': {'state': '0x64fdb88', 'payload': '0x64fdb70'},
                                  '3': {'state': '0x64fdb48', 'payload': '0x64fdb30'}}}
    rec['selector_b'] = {'tag3': {'state': '0x64fdba8', 'payload': '0x64fdb90'}, 'other_tags': 'jmp [0x64e5be8]'}
    rec['once'] = once_descriptor(img)
    rec['statics'] = statics(img)
    rec['sets'] = sets(img)
    relocs = {hex(a): [hex(o) for o, (t, sym, add) in sorted(img.relocs.items()) if add == a]
              for a in (SEL_A, SEL_B)}
    if relocs != {hex(SEL_A): [hex(SLOT_A)], hex(SEL_B): [hex(SLOT_B)]}:
        raise ValueError(f'entry relocations {relocs}')
    rec['entry_relocations'] = relocs
    cen = {}
    for name, lo, hi in (('entry_a', SEL_A, SEL_A + 1), ('entry_b', SEL_B, SEL_B + 1), ('slot_a', SLOT_A, SLOT_A + 8),
                         ('slot_b', SLOT_B, SLOT_B + 8), ('statics', STATICS_LO, STATICS_HI),
                         ('rodata_keys', RODATA_LO, RODATA_HI), ('enum_chain_text', 0x482104, 0x48210e)):
        c = census(img, lo, hi)
        if c['candidates_without_fde'] or c['candidates_not_covered_by_decoded_instruction']:
            raise ValueError(f'{name}: unresolved candidates')
        cen[name] = c
    if cen['entry_a']['references'] or cen['entry_b']['references']:
        raise ValueError('direct references to selector entries')
    if any(r['write'] for r in cen['statics']['references']):
        raise ValueError('store into a lazy static')
    if len(cen['slot_a']['references']) != 25 or len(cen['slot_b']['references']) != 3 or \
            len(cen['statics']['references']) != 55 or len(cen['rodata_keys']['references']) != 14:
        raise ValueError('census counts changed')
    init_fdes = {f'{a:#x}' for a, _ in [EXPECTED_FDES[n] for n in ('wrapper_initializer', 'tag3_initializer',
                 'tag1_initializer', 'tag2_initializer', 'gated_initializer')]}
    if {r['fde'][0] for r in cen['rodata_keys']['references']} != init_fdes:
        raise ValueError('rodata key table referenced outside initializers')
    owners = {}
    for r in cen['statics']['references']:
        t = int(r['target'], 16)
        band = 'tag_statics' if t < 0x64fdb90 else 'wrapper_static' if t < 0x64fdbb0 else 'gated_static'
        owners.setdefault(band, set()).add(r['fde'][0])
    owners = {k: sorted(v) for k, v in sorted(owners.items())}
    if owners != {'gated_static': ['0x2aeaef0', '0x2cb6500'],
                  'tag_statics': ['0x46e7ec0', '0x46f3fc0'],
                  'wrapper_static': ['0x2cbfd10', '0x3c35a10', '0x3c377b0', '0x4224b30', '0x46f40b0']}:
        raise ValueError(f'static reference owners {owners}')
    cen['static_reference_owners'] = owners
    rec['census'] = cen
    sites = []
    for slot, refs_ in (('slot_a', cen['slot_a']['references']), ('slot_b', cen['slot_b']['references'])):
        for r in refs_:
            va = int(r['va'], 16)
            hops = chain_source(img, va)
            sites.append({'site': r['va'], 'via': slot, 'kind': r['text'].split()[0], 'fde': r['fde'],
                          'tag_source': hops, 'class': classify(hops)})
    rec['call_sites'] = sites
    b9a, f170a = disp_stores(img, 0xb9a), disp_stores(img, 0x170a)
    if [s['va'] for s in b9a['stores'] if s['size'] == 1] != ['0x2fc32ad'] or \
            [s for s in f170a['stores'] if s['size'] == 1]:
        raise ValueError('chain field store census changed')
    vt = img.relative(0x6491348)
    name = img.read(0x482104, 10)
    if vt != 0x46ddb50 or name != b'enum Chain' or img.read(0x44f07a, 30) != \
            b'\x0einvalid type: \xc0\x0b, expected \xc0\x00':
        raise ValueError('chain type binding')
    rec['chain_field'] = {'byte_stores_disp_0xb9a': b9a, 'byte_stores_disp_0x170a': f170a,
                          'visitor_vtable': '0x6491330', 'expecting_fn': hex(vt), 'expecting_text': name.decode(),
                          'error_template_va': '0x44f07a'}
    return rec


def mutate(data, va_off, new):
    b = bytearray(data)
    b[va_off:va_off + len(new)] = new
    return bytes(b)


def controls(img):
    """Each corruption must make the named checker fail; checkers run on the in-memory copy only."""
    d, out = img.data, []
    word1 = img.read(JUMP_TABLE + 4, 4)
    word2 = img.read(JUMP_TABLE + 8, 4)
    rela = next(s for s in img.secs if s['name'] == '.rela.dyn')
    rela_index = None
    for i in range(rela['size'] // 24):
        if struct.unpack_from('<Q', d, rela['offset'] + 24 * i)[0] == 0x64fdb70:
            rela_index = rela['offset'] + 24 * i + 16
    cases = [
        ('swap jump-table words for tags 1 and 2', lambda m: jump_table(m),
         [(img.off(JUMP_TABLE + 4), word2), (img.off(JUMP_TABLE + 8), word1)]),
        ('selector B compares the tag with 2', lambda m: check_facts(m, 'selector_b'),
         [(img.off(0x46f40b3), b'\x02')]),
        ('flip one Testnet key immediate byte', lambda m: sets(m), [(img.off(0x46e8813), b'\x00')]),
        ('retarget static 0x64fdb70 to the tag-1 initializer', lambda m: statics(m),
         [(rela_index, struct.pack('<q', 0x46e7ff0))]),
        ('make the initial state of 0x64fdb68 complete', lambda m: statics(m), [(img.off(0x64fdb68), b'\x00')]),
        ('turn a static load into a store', lambda m: no_store_fde(m, 0x46f3fc0),
         [(img.off(0x46f3fd9), b'\x89')]),
        ('change the panic text', lambda m: panic_arm(m), [(img.off(0x7de6a6), b'I')]),
        ('change the Location line', lambda m: panic_arm(m), [(img.off(0x6493830 + 16), b'\x6e')]),
        ('change the expecting text', lambda m: chain_type(m), [(img.off(0x482104), b'E')]),
        ('replace the wrapper extra key immediate', lambda m: check_facts(m, 'wrapper_initializer'),
         [(img.off(0x46e7fae), b'\x00')]),
    ]
    for name, fn, patches in cases:
        b = bytearray(d)
        for o, new in patches:
            b[o:o + len(new)] = new
        m = Image(bytes(b), check_digest=False)
        m._fdes = img._fdes
        try:
            fn(m)
        except (ValueError, KeyError, StopIteration):
            out.append({'control': name, 'rejected': True})
            continue
        raise SystemExit(f'control not rejected: {name}')
    try:
        Image(mutate(d, 0, b'\x7fELG'))
    except ValueError:
        out.append({'control': 'wrong input digest', 'rejected': True})
    else:
        raise SystemExit('digest control not rejected')
    return out


def no_store_fde(img, start):
    s, e = img.fde_of(start)
    for i in img.decode(s, e):
        for tgt, write in refs(i):
            if STATICS_LO <= tgt < STATICS_HI and write:
                raise ValueError(f'{i.address:#x} stores into {tgt:#x}')
    return True


def chain_type(img):
    if img.read(0x482104, 10) != b'enum Chain':
        raise ValueError('expecting text')
    return check_facts(img, 'chain_field_store')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target', default=str(TARGET))
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = Image(Path(args.target).read_bytes())
    rec = build(img)
    rec['controls'] = controls(img)
    rec['tools'] = {'capstone': capstone.__version__}
    text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    path = HERE / 'records.json'
    if args.write:
        path.write_text(text)
    elif path.read_text() != text:
        raise SystemExit('records.json differs from regenerated records')
    print(f"ok: {sum(rec['instruction_facts'].values())} instruction facts, {len(rec['call_sites'])} selector call "
          f"sites, {len(rec['census']['statics']['references'])} static references, 5 statics, "
          f"{len(rec['controls'])} controls rejected")


if __name__ == '__main__':
    main()
