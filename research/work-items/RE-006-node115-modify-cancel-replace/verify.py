#!/usr/bin/env python3
"""Verify the RE-006 node #115 modify-row cancel/replace packet against the pinned ELF.

Static decoding, plus short runs of six cancel wrappers in the shared offline
interpreter (tools/x86_115.py). The target is never executed natively. Every
claim in records.json is re-derived from the authenticated binary; each
corruption control overlays bytes in memory and must be rejected by the
semantic checks.
"""
import argparse
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP, X86_REG_RSP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BRANCH_STOP = {'ret', 'ud2', 'int3', 'hlt'}


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, label):
    if not condition:
        raise ValueError(label)


class Image:
    def __init__(self, data, overlays=()):
        self.data = data
        self.secs = sections(data)
        self.overlays = list(overlays)  # [(va, bytes), ...]
        self._cache = {}

    def get(self, va, size):
        for s in self.secs:
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                raw = bytearray(self.data[off:off + size])
                for o_va, o_bytes in self.overlays:
                    for i, b in enumerate(o_bytes):
                        rel = o_va + i - va
                        if 0 <= rel < size:
                            raw[rel] = b
                return bytes(raw)
        raise ValueError(f'unbacked VA {va:#x}')


def decoder():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def norm_text(ins):
    """Instruction text with RIP-relative operands replaced by their absolute target."""
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return f'{ins.mnemonic} rip->{ins.address + ins.size + op.mem.disp:#x} size={ins.size}'
    return f'{ins.mnemonic} {ins.op_str}'.strip()


class Ctx:
    def __init__(self, image, fdes, md):
        self.image, self.fdes, self.md = image, fdes, md
        self.starts = [f['start'] for f in fdes]
        self._decoded = {}
        self._preds = {}

    def fde_of(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        if i >= 0 and self.fdes[i]['start'] <= va < self.fdes[i]['end']:
            return self.fdes[i]
        return None

    def decode(self, start):
        """Decode an FDE body from its start; returns (ordered list, address->insn map)."""
        if start not in self._decoded:
            f = self.fde_of(start)
            require(f is not None and f['start'] == start, f'FDE start {start:#x}')
            body = self.image.get(f['start'], f['end'] - f['start'])
            rows = list(self.md.disasm(body, f['start']))
            self._decoded[start] = (rows, {r.address: r for r in rows})
        return self._decoded[start]

    def insn(self, fde_start, address):
        _, by_addr = self.decode(fde_start)
        ins = by_addr.get(address)
        require(ins is not None, f'instruction start {address:#x} in FDE {fde_start:#x}')
        return ins


def direct_target(ins):
    if len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM:
        return ins.operands[0].imm
    return None


def check_fdes(ctx, packet, hashes=True):
    for name, row in packet['fdes'].items():
        start, end = int(row['start'], 16), int(row['end'], 16)
        f = ctx.fde_of(start)
        require(f is not None and f['start'] == start and f['end'] == end, f'FDE extent {name}')
        if hashes:
            body = ctx.image.get(start, end - start)
            require(hashlib.sha256(body).hexdigest() == row['sha256'], f'FDE body hash {name}')


def check_calls(ctx, packet):
    for row in packet['calls']:
        site, target, fde = int(row['site'], 16), int(row['target'], 16), int(row['fde'], 16)
        ins = ctx.insn(fde, site)
        require(ins.mnemonic == 'call' and direct_target(ins) == target, f'call {row["label"]}')
        tf = ctx.fde_of(target)
        require(tf is not None and tf['start'] == target, f'call target FDE start {row["label"]}')


def check_slot_calls(ctx, packet, relocs):
    """Indirect calls through RIP-relative slots resolved by R_X86_64_RELATIVE relocations."""
    for row in packet['slot_calls']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == 'call' and len(mem) == 1, f'slot call shape {row["label"]}')
        slot = ins.address + ins.size + mem[0].mem.disp
        require(slot == int(row['slot'], 16), f'slot call slot {row["label"]}')
        r = relocs.get(slot)
        require(r is not None and (r[0] & 0xffffffff) == 8 and r[1] == int(row['target'], 16),
                f'slot call relocation {row["label"]}')
        tf = ctx.fde_of(r[1])
        require(tf is not None and tf['start'] == r[1], f'slot call target FDE start {row["label"]}')


def check_insns(ctx, packet):
    for row in packet['insns']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        require(norm_text(ins) == row['text'], f'instruction {row["label"]}')


def check_locations(ctx, packet, relocs):
    for row in packet['locations']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == 'lea' and len(mem) == 1, f'location lea {row["label"]}')
        loc = ins.address + ins.size + mem[0].mem.disp
        r = relocs.get(loc)
        require(r is not None and (r[0] & 0xffffffff) == 8, f'location relocation {row["label"]}')
        length, line, col = struct.unpack('<QII', ctx.image.get(loc + 8, 16))
        path = ctx.image.get(r[1], length).decode('utf-8', 'replace')
        require((path, line, col) == (row['file'], row['line'], row['column']), f'location value {row["label"]}')


def scan_direct_sites(ctx, text, targets):
    """Whole-.text E8/E9 scan, each hit validated as a decoded instruction start."""
    base, size = text['address'], text['size']
    raw = ctx.image.get(base, size)
    found = {t: [] for t in targets}
    try:
        import numpy as np
        buf = np.frombuffer(raw, dtype=np.uint8)
        for op in (0xE8, 0xE9):
            pos = np.nonzero(buf[:-4] == op)[0].astype(np.int64)
            rel = (buf[pos + 1].astype(np.int64) | (buf[pos + 2].astype(np.int64) << 8) |
                   (buf[pos + 3].astype(np.int64) << 16) | (buf[pos + 4].astype(np.int64) << 24))
            rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
            tgt = pos + base + 5 + rel
            for t in targets:
                for p in pos[tgt == t]:
                    found[t].append(int(p) + base)
    except ImportError:  # pure-Python fallback, slower but equivalent
        for op in (0xE8, 0xE9):
            p = raw.find(bytes([op]))
            while 0 <= p <= size - 5:
                t = base + p + 5 + struct.unpack_from('<i', raw, p + 1)[0]
                if t in found:
                    found[t].append(base + p)
                p = raw.find(bytes([op]), p + 1)
    validated = {}
    for t, sites in found.items():
        ok = []
        for va in sorted(sites):
            f = ctx.fde_of(va)
            if f is None:
                continue
            _, by_addr = ctx.decode(f['start'])
            ins = by_addr.get(va)
            if ins is not None and ins.mnemonic in ('call', 'jmp') and direct_target(ins) == t:
                ok.append(f'{ins.mnemonic}@{va:#x}')
        validated[t] = ok
    return validated


def check_census(ctx, packet, text):
    targets = [int(r['target'], 16) for r in packet['census']]
    observed = scan_direct_sites(ctx, text, targets)
    for row in packet['census']:
        require(observed[int(row['target'], 16)] == row['sites'], f'census {row["label"]}')


def check_twin(ctx, packet):
    """Codegen twins: same length and layout; differences limited to the recorded list."""
    for tw in packet['twins']:
        a, b = int(tw['a'], 16), int(tw['b'], 16)
        ra, _ = ctx.decode(a)
        rb, _ = ctx.decode(b)
        require(len(ra) == len(rb) == tw['instructions'], f'twin instruction count {tw["a"]}')
        diffs = []
        for x, y in zip(ra, rb):
            require(x.address - a == y.address - b, f'twin instruction alignment {tw["a"]}')
            if x.bytes != y.bytes and norm_text(x) != norm_text(y):
                diffs.append([f'{x.address:#x}', norm_text(x), f'{y.address:#x}', norm_text(y)])
        require(diffs == tw['differences'], f'twin difference list {tw["a"]}')


def check_literals(ctx, packet):
    for row in packet['literals']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == 'lea' and len(mem) == 1, f'literal lea {row["label"]}')
        va = ins.address + ins.size + mem[0].mem.disp
        require(va == int(row['va'], 16), f'literal address {row["label"]}')
        text = ctx.image.get(va, row['length']).decode('utf-8', 'replace')
        require(text == row['text'], f'literal text {row["label"]}')


FAMILY = {
    'rax': {'rax', 'eax', 'ax', 'al', 'ah'},
    'rbx': {'rbx', 'ebx', 'bx', 'bl', 'bh'},
    'rcx': {'rcx', 'ecx', 'cx', 'cl', 'ch'},
    'rdx': {'rdx', 'edx', 'dx', 'dl', 'dh'},
    'rsi': {'rsi', 'esi', 'si', 'sil'},
    'rdi': {'rdi', 'edi', 'di', 'dil'},
    'rbp': {'rbp', 'ebp', 'bp', 'bpl'},
}
for _n in range(8, 16):
    FAMILY[f'r{_n}'] = {f'r{_n}', f'r{_n}d', f'r{_n}w', f'r{_n}b'}
CALLER_SAVED = {'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'}


def written_families(ins, reg_names):
    """The protected registers (by family) that the instruction writes at any width."""
    _, written = ins.regs_access()
    names = {ins.reg_name(r) for r in written}
    return {r for r in reg_names if names & FAMILY[r]}


def writes_reg(ins, reg_names):
    """True when the instruction writes any width of a protected register."""
    return bool(written_families(ins, reg_names))


# Capstone 5.0.7 marks the memory destination of SSE stores as read only, for
# example `movups xmmword ptr [rsp + 0x78], xmm0` at 0x58df479. A memory first
# operand of a multi-operand instruction is therefore also treated as written,
# unless the instruction only compares it (as in RE-006-node115-modify-replace-slot-reuse).
COMPARE_FIRST = frozenset({'cmp', 'test', 'bt'})


def mem_written(ins, index, op):
    """Whether memory operand `index` of `ins` is written."""
    if op.access & capstone.CS_AC_WRITE:
        return True
    return index == 0 and len(ins.operands) > 1 and ins.mnemonic not in COMPARE_FIRST


def writes_stack(ins, lo, hi):
    for i, op in enumerate(ins.operands):
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.index == 0:
            if mem_written(ins, i, op):
                s, e = op.mem.disp, op.mem.disp + op.size
                if s < hi and lo < e:
                    return True
    return False


def trace_path(ctx, path):
    """Walk explicit hops; return calls, branch decisions and escaping frame addresses.

    Every hop is straight-line code from one decoded instruction start to another;
    consecutive hops are joined by the last instruction's jmp, jcc or fallthrough.
    Protected registers/stack slots must not be written by caller instructions on
    the walk; callee-saved registers may cross calls, caller-saved ones may not
    (except at the final instruction, which is the consuming call). A walk may
    name the instructions that define a protected register ('allowed_writes':
    address -> registers); each such instruction is also pinned by an insns fact,
    and any other write to that register on the walk is rejected.
    """
    name = path['name']
    rows, _ = ctx.decode(int(path['fde'], 16))
    index = {r.address: i for i, r in enumerate(rows)}
    hops = [(int(s, 16), int(e, 16)) for s, e in path['hops']]
    regs = path.get('preserve_registers', [])
    allowed = {int(a, 16): set(r) for a, r in path.get('allowed_writes', {}).items()}
    defined = set()
    slots = [(int(s, 16), int(s, 16) + n) for s, n in path.get('preserve_stack', [])]
    calls, decisions, frame = [], [], []
    final = hops[-1][1]
    for k, (start, end) in enumerate(hops):
        require(start in index and end in index and index[start] <= index[end], f'path hop bounds {name}')
        for i in range(index[start], index[end] + 1):
            ins = rows[i]
            is_branch = ins.group(capstone.CS_GRP_JUMP) or ins.mnemonic in BRANCH_STOP
            require(ins.address == end or not is_branch, f'path hop interior branch {name} {ins.address:#x}')
            require(ins.mnemonic not in BRANCH_STOP, f'path terminator {name}')
            if ins.mnemonic == 'lea':
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP:
                        require(op.mem.index == 0, f'indexed frame address {name}')
                        frame.append((ins.address, op.mem.disp))
            elif ins.mnemonic == 'mov' and ins.op_str.endswith(', rsp'):
                frame.append((ins.address, 0))
            if slots and ins.mnemonic.startswith(('rep', 'movs', 'stos')):
                raise ValueError(f'path string write {name} {ins.address:#x}')
            if ins.mnemonic == 'call':
                if ins.address != final:
                    require(not set(regs) & CALLER_SAVED, f'caller-saved register across call {name}')
                t = direct_target(ins)
                calls.append(f'{ins.address:#x}->{t:#x}' if t is not None else f'{ins.address:#x}->indirect')
            elif regs and written_families(ins, regs) - allowed.get(ins.address, set()):
                raise ValueError(f'path register write {name} {ins.address:#x}')
            elif regs and ins.address in allowed:
                require(allowed[ins.address] <= written_families(ins, regs), f'path definition {name} {ins.address:#x}')
                defined.add(ins.address)
            if slots and any(writes_stack(ins, lo, hi) for lo, hi in slots):
                raise ValueError(f'path stack write {name} {ins.address:#x}')
        if k + 1 < len(hops):
            ins = rows[index[end]]
            nxt = hops[k + 1][0]
            fall = ins.address + ins.size
            if ins.mnemonic == 'jmp':
                require(direct_target(ins) == nxt, f'path jmp edge {name}')
                decisions.append(f'{ins.address:#x}:jmp')
            elif ins.group(capstone.CS_GRP_JUMP):
                t = direct_target(ins)
                require(nxt in (t, fall) and t != fall, f'path branch edge {name}')
                decisions.append(f'{ins.address:#x}:{"taken" if nxt == t else "fallthrough"}')
            else:
                require(nxt == fall, f'path fallthrough edge {name}')
    require(defined == set(allowed), f'path definitions on walk {name}')
    # A frame pointer materialized on the walk could let a callee (or a write
    # through that register) reach a preserved slot. Writes are assumed never to
    # precede the pointer, so only pointers below a slot's end are a risk; each
    # must be listed, with the reviewed reason, as an explicit assumption.
    reviewed = path.get('reviewed_frame_pointers', {})
    low = set()
    for address, disp in frame:
        if any(disp < hi for _, hi in slots):
            low.add(f'{address:#x}:rsp+{disp:#x}')
    require(low == set(reviewed), f'path reviewed frame pointers {name}')
    frame = [f'{a:#x}:rsp+{d:#x}' for a, d in frame]
    outcome = dict(d.split(':') for d in decisions)
    for group in path.get('consistent', []):
        # Branches that re-test one unchanged value must agree on the witness.
        seen = {outcome.get(a) for a in group}
        require(None not in seen and len(seen) == 1, f'path inconsistent re-test {name}')
    return {'calls': calls, 'decisions': decisions, 'frame_pointers': frame}


def check_paths(ctx, packet):
    pinned = {(int(r['fde'], 16), int(r['address'], 16)) for r in packet['insns']}
    for path in packet['paths']:
        for a in path.get('allowed_writes', {}):
            require((int(path['fde'], 16), int(a, 16)) in pinned, f'path definition not pinned {path["name"]} {a}')
        got = trace_path(ctx, path)
        for key in ('calls', 'decisions', 'frame_pointers'):
            require(got[key] == path[key], f'path {key} {path["name"]}')


def cfg_predecessors(ctx, fde):
    """Intraprocedural predecessor map of an FDE body decoded from its start.

    Edges are fallthroughs (also after calls: called routines are assumed to
    return) and direct jmp/jcc targets inside the body, each of which must be a
    decoded instruction start. ret/ud2/int3/hlt and direct jumps that leave the
    body end a path. Any indirect jump would make the graph incomplete and is
    rejected.
    """
    if fde not in ctx._preds:
        rows, by_addr = ctx.decode(fde)
        f = ctx.fde_of(fde)
        preds = {r.address: [] for r in rows}
        for ins in rows:
            succ = []
            if ins.mnemonic in BRANCH_STOP:
                pass
            elif ins.group(capstone.CS_GRP_JUMP):
                t = direct_target(ins)
                require(t is not None, f'reaching indirect jump {ins.address:#x}')
                if f['start'] <= t < f['end']:
                    require(t in by_addr, f'reaching branch into an instruction {ins.address:#x}')
                    succ.append(t)
                if ins.mnemonic != 'jmp':
                    succ.append(ins.address + ins.size)
            else:
                succ.append(ins.address + ins.size)
            for s in succ:
                if s in preds:
                    preds[s].append(ins.address)
        ctx._preds[fde] = preds
    return ctx._preds[fde]


def reaching_definitions(ctx, fde, use, register=None, slot=None):
    """Every definition of a register family or RSP-relative slot that reaches `use`.

    Searches backwards over all predecessors of `use` in the FDE graph. A path
    ends at the first instruction that writes the register (at any width) or
    overlaps the slot; a call defines the caller-saved registers, while the
    callee-saved ones are assumed preserved. A path that reaches the FDE start
    without a definition contributes 'entry'. For a slot, RSP may not move on
    any searched path (calls excepted), so the displacement keeps its meaning.
    """
    rows, by_addr = ctx.decode(fde)
    preds = cfg_predecessors(ctx, fde)
    require(use in by_addr, f'reaching use {use:#x}')
    defs, seen = set(), set()
    if use == fde:
        defs.add('entry')
    work = list(preds[use])
    while work:
        a = work.pop()
        if a in seen:
            continue
        seen.add(a)
        ins = by_addr[a]
        if register is not None:
            hit = (ins.mnemonic == 'call' and register in CALLER_SAVED) or writes_reg(ins, [register])
        else:
            lo, hi = slot
            if ins.mnemonic != 'call':
                _, written = ins.regs_access()
                require(not any(ins.reg_name(r) == 'rsp' for r in written), f'reaching rsp moves {a:#x}')
            hit = ins.mnemonic != 'lea' and writes_stack(ins, lo, hi)
        if hit:
            defs.add(f'{a:#x}')
            continue
        if a == fde:
            defs.add('entry')
        work.extend(preds[a])
    return sorted(defs, key=lambda d: -1 if d == 'entry' else int(d, 16))


def check_reaching(ctx, packet):
    """All-path reaching definitions at pinned uses.

    Each row names a use (an insns fact or a recorded call site) and the exact set
    of definitions that reach it on every path from the FDE start; each definition
    is an insns fact, or 'entry' for an incoming argument. Slot rows also need a
    frame-slot census of the same FDE that covers the slot and shows no frame
    pointer below its end, so that no callee can write it.
    """
    pinned = {(int(r['fde'], 16), int(r['address'], 16)) for r in packet['insns']}
    sites = pinned | {(int(r['fde'], 16), int(r['site'], 16)) for r in packet['calls']}
    for row in packet['reaching']:
        label, fde, use = row['label'], int(row['fde'], 16), int(row['use'], 16)
        require((fde, use) in sites, f'reaching use not pinned {label}')
        for d in row['definitions']:
            require(d == 'entry' or (fde, int(d, 16)) in pinned, f'reaching definition not pinned {label}')
        if 'register' in row:
            got = reaching_definitions(ctx, fde, use, register=row['register'])
        else:
            lo, hi = int(row['slot'][0], 16), int(row['slot'][0], 16) + row['slot'][1]
            require(any(int(c['fde'], 16) == fde and int(c['lo'], 16) <= lo and hi <= int(c['hi'], 16)
                        and c['low_pointers'] == [] for c in packet['frame_slots']), f'reaching slot census {label}')
            got = reaching_definitions(ctx, fde, use, slot=(lo, hi))
        require(got == row['definitions'], f'reaching {label}')


def check_reciprocals(ctx, packet):
    """movabs/mul/shr sequences that implement exact unsigned division for all u64.

    Besides the constant and the shift, each row pins the register the constant is
    loaded into, the dividend move into RAX (and its source), the MUL operand, the
    move of the high product half out of RDX and the shifted register. Between
    `linear_from` and the shift the code must be branch- and call-free, and the
    constant register (from the movabs, when it is in that window), RAX (dividend
    to MUL), RDX (MUL to quotient move) and the quotient register (to the shift)
    must not be written in between.
    """
    for row in packet['reciprocals']:
        label, fde = row['label'], int(row['fde'], 16)
        mov = ctx.insn(fde, int(row['movabs'], 16))
        shr = ctx.insn(fde, int(row['shr'], 16))
        require(mov.mnemonic == 'movabs' and mov.operands[1].type == X86_OP_IMM, f'reciprocal constant {label}')
        require(shr.mnemonic == 'shr' and shr.operands[1].type == X86_OP_IMM, f'reciprocal shift {label}')
        m, s, d = mov.operands[1].imm & (2 ** 64 - 1), 64 + shr.operands[1].imm, row['divisor']
        # m = ceil(2^s / d) and m*d - 2^s <= 2^(s-64) make floor(n*m / 2^s) == n // d for all n < 2^64.
        require(m == -(-(1 << s) // d) and m * d - (1 << s) <= 1 << (s - 64), f'reciprocal exactness {label}')
        require(hex(m) == row['constant'] and s == row['total_shift'], f'reciprocal values {label}')
        reg, q = row['register'], row['quotient_register']
        require(mov.reg_name(mov.operands[0].reg) == reg, f'reciprocal constant register {label}')
        dividend = ctx.insn(fde, int(row['dividend'], 16))
        mul = ctx.insn(fde, int(row['mul'], 16))
        quot = ctx.insn(fde, int(row['quotient'], 16))
        require(norm_text(dividend) == f'mov rax, {row["dividend_source"]}', f'reciprocal dividend {label}')
        require(norm_text(mul) == f'mul {reg}', f'reciprocal multiplier {label}')
        require(norm_text(quot) == f'mov {q}, rdx', f'reciprocal quotient move {label}')
        require(shr.reg_name(shr.operands[0].reg) == q, f'reciprocal shifted register {label}')
        rows, _ = ctx.decode(fde)
        index = {r.address: i for i, r in enumerate(rows)}
        lo, hi = index[int(row['linear_from'], 16)], index[shr.address]
        anchors = {name: index[ins.address] for name, ins in
                   (('movabs', mov), ('dividend', dividend), ('mul', mul), ('quotient', quot))}
        require(lo <= anchors['dividend'] < anchors['mul'] < anchors['quotient'] < hi, f'reciprocal order {label}')
        guards = [('dividend', 'mul', 'rax'), ('dividend', 'mul', reg), ('mul', 'quotient', 'rdx'),
                  ('quotient', None, q)]
        if lo <= anchors['movabs']:
            guards.append(('movabs', 'mul', reg))
        for i in range(lo, hi + 1):
            ins = rows[i]
            require(ins.address == shr.address or not (ins.group(capstone.CS_GRP_JUMP) or ins.mnemonic in BRANCH_STOP
                                                       or ins.mnemonic == 'call'), f'reciprocal linear {label}')
            for first, last, r in guards:
                if anchors[first] < i < (anchors[last] if last else hi) and writes_reg(ins, [r]):
                    raise ValueError(f'reciprocal operand overwritten {label} {ins.address:#x}')


class RefScan:
    """Every .text instruction whose rel32 or RIP-relative disp32 resolves into a watched range.

    Each 4-byte window of .text is read as a signed displacement that ends an
    instruction, either last or followed by a 1-, 2- or 4-byte immediate. A window
    that resolves into a watched range is a candidate. It counts only when decoding
    its FDE from the start gives an instruction that covers the window and whose
    branch target or RIP-relative operand lies in the range. A candidate outside
    every FDE is reported as such. Candidates come from the authenticated image once.
    For an overlay, windows touching a patched byte are re-read from the overlaid
    image, and every candidate is re-decoded from it.
    """
    IMMEDIATES = (0, 1, 2, 4)

    def __init__(self, image, text, ranges, relocs):
        self.base, self.size = text['address'], text['size']
        self.ranges = sorted(ranges)
        self.relocs = relocs
        self.candidates = self._scan(image.get(self.base, self.size))

    def _scan(self, raw):
        out = set()
        n = len(raw)
        try:
            import numpy as np
        except ImportError:  # pure-Python fallback: same windows, much slower
            for p in range(n - 3):
                disp = struct.unpack_from('<i', raw, p)[0]
                for imm in self.IMMEDIATES:
                    t = self.base + p + 4 + imm + disp
                    if any(lo <= t < hi for lo, hi in self.ranges):
                        out.add(self.base + p)
            return out
        buf = np.frombuffer(raw, dtype=np.uint8)
        chunk = 1 << 23
        for s in range(0, n - 3, chunk):
            e = min(n - 3, s + chunk)
            w = (buf[s:e].astype(np.int64) | (buf[s + 1:e + 1].astype(np.int64) << 8) |
                 (buf[s + 2:e + 2].astype(np.int64) << 16) | (buf[s + 3:e + 3].astype(np.int64) << 24))
            w = np.where(w >= 1 << 31, w - (1 << 32), w)
            p = np.arange(s, e, dtype=np.int64) + self.base
            for imm in self.IMMEDIATES:
                t = p + 4 + imm + w
                hit = np.zeros(e - s, dtype=bool)
                for lo, hi in self.ranges:
                    hit |= (t >= lo) & (t < hi)
                out.update(int(x) for x in p[hit])
        return out

    def sites(self, ctx, lo, hi):
        require((lo, hi) in self.ranges, f'unwatched reference range {lo:#x}')
        windows = set(self.candidates)
        for va, patch in ctx.image.overlays:
            for wv in range(max(self.base, va - 3), min(self.base + self.size - 4, va + len(patch)) + 1):
                disp = struct.unpack('<i', ctx.image.get(wv, 4))[0]
                if any(lo <= wv + 4 + imm + disp < hi for imm in self.IMMEDIATES):
                    windows.add(wv)
        found = set()
        for wv in windows:
            f = ctx.fde_of(wv)
            if f is None:
                found.add(f'outside-fde@{wv:#x}')
                continue
            rows, _ = ctx.decode(f['start'])
            starts = [r.address for r in rows]
            i = bisect.bisect_right(starts, wv) - 1
            if i < 0 or not rows[i].address <= wv < rows[i].address + rows[i].size:
                continue
            ins, target = rows[i], None
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    target = ins.address + ins.size + op.mem.disp
            if target is None and (ins.group(capstone.CS_GRP_JUMP) or ins.mnemonic == 'call'):
                target = direct_target(ins)
            if target is not None and lo <= target < hi:
                found.add(f'{ins.mnemonic}@{ins.address:#x}')
        return sorted(found, key=lambda s: int(s.split('@')[1], 16))

    def relocation_hits(self, lo, hi):
        return sorted(f'{slot:#x}' for slot, (_, addend) in self.relocs.items() if lo <= addend < hi)


def check_gates(ctx, packet, refs):
    """Mode-gated bodies: with ESI == 0 the body returns before its first memory access.

    For each body: the decoded prologue ends in `test esi, esi; je E`, and E starts a
    straight epilogue (`add rsp`, pops, `ret`). Every rel32 or RIP-relative reference
    to the body start, and every relocation addend there, is a recorded direct call.
    Each call is directly preceded by `xor esi, esi`. Its FDE has no direct branch
    to the call and no register-indirect jump. The panic template is referenced only
    from the gated bodies.
    """
    gated = set()
    for row in packet['gates']:
        label, fde = row['label'], int(row['fde'], 16)
        gated.add(fde)
        rows, by_addr = ctx.decode(fde)
        n = len(row['prologue'])
        require([norm_text(r) for r in rows[:n]] == row['prologue'], f'gate prologue {label}')
        gate = rows[n - 1]
        epilogue_at = int(row['epilogue_at'], 16)
        require(gate.mnemonic == 'je' and gate.address == int(row['branch'], 16)
                and direct_target(gate) == epilogue_at, f'gate branch {label}')
        require(norm_text(rows[n - 2]) == 'test esi, esi', f'gate test {label}')
        require(epilogue_at in by_addr, f'gate epilogue start {label}')
        start = rows.index(by_addr[epilogue_at])
        epilogue = rows[start:start + len(row['epilogue'])]
        require([norm_text(r) for r in epilogue] == row['epilogue'], f'gate epilogue {label}')
        require(epilogue[-1].mnemonic == 'ret' and all(
            a.address + a.size == b.address for a, b in zip(epilogue, epilogue[1:])), f'gate epilogue shape {label}')
        require(refs.sites(ctx, fde, fde + 1) == row['callers'], f'gate references {label}')
        require(refs.relocation_hits(fde, fde + 1) == [], f'gate relocations {label}')
        for site in row['callers']:
            mnemonic, address = site.split('@')
            address = int(address, 16)
            require(mnemonic == 'call', f'gate caller kind {label}')
            f = ctx.fde_of(address)
            crows, _ = ctx.decode(f['start'])
            k = [r.address for r in crows].index(address)
            prev = crows[k - 1]
            require(norm_text(prev) == 'xor esi, esi' and prev.address + prev.size == address,
                    f'gate caller mode {label} {site}')
            require(not any(direct_target(r) == address for r in crows
                            if r.group(capstone.CS_GRP_JUMP)), f'gate caller entered past mode {label} {site}')
            require(not any(r.mnemonic == 'jmp' and direct_target(r) is None for r in crows),
                    f'gate caller indirect jump {label} {site}')
    tpl = packet['gate_template']
    lo = int(tpl['va'], 16)
    hi = lo + tpl['range']
    require(ctx.image.get(lo, len(tpl['prefix'])) == tpl['prefix'].encode('latin-1'), 'gate template bytes')
    # The message text exists once in the whole file, so no other copy can carry it.
    require(ctx.image.data.count(tpl['prefix'][1:].encode()) == 1, 'gate template unique in file')
    sites = refs.sites(ctx, lo, hi)
    require(sites == tpl['sites'], 'gate template references')
    require(all(ctx.fde_of(int(s.split('@')[1], 16))['start'] in gated for s in sites), 'gate template owner')
    require(refs.relocation_hits(lo, hi) == [], 'gate template relocations')


def check_import_calls(ctx, packet, relocs):
    """Indirect calls through a GLOB_DAT/JUMP_SLOT slot bound to a named dynamic symbol."""
    dynsym = [s for s in ctx.image.secs if s['name'] == '.dynsym'][0]
    dynstr = [s for s in ctx.image.secs if s['name'] == '.dynstr'][0]
    data = ctx.image.data
    for row in packet['import_calls']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == 'call' and len(mem) == 1, f'import call shape {row["label"]}')
        slot = ins.address + ins.size + mem[0].mem.disp
        require(slot == int(row['slot'], 16), f'import call slot {row["label"]}')
        r = relocs.get(slot)
        require(r is not None and (r[0] & 0xffffffff) == row['type'], f'import call relocation {row["label"]}')
        name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * (r[0] >> 32))[0]
        start = dynstr['offset'] + name_off
        require(data[start:data.index(b'\0', start)].decode() == row['symbol'], f'import call symbol {row["label"]}')


def check_frame_slots(ctx, packet):
    """Whole-FDE census of writes to one stack slot.

    Lists every RSP-based write that overlaps [lo, hi), every RSP-based pointer
    below hi that is materialized (through it a callee could reach the slot),
    and every instruction other than push, pop, call and ret that changes RSP.
    """
    for row in packet['frame_slots']:
        label, fde = row['label'], int(row['fde'], 16)
        lo, hi = int(row['lo'], 16), int(row['hi'], 16)
        rows, _ = ctx.decode(fde)
        writes, low, adjust = [], [], []
        for ins in rows:
            if ins.mnemonic != 'lea' and writes_stack(ins, lo, hi):
                writes.append(f'{ins.address:#x}')
            if ins.mnemonic == 'lea':
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.disp < hi:
                        low.append(f'{ins.address:#x}:rsp+{op.mem.disp:#x}')
            elif ins.mnemonic == 'mov' and ins.op_str.endswith(', rsp'):
                low.append(f'{ins.address:#x}:rsp')
            if ins.mnemonic not in ('push', 'pop', 'call', 'ret'):
                _, written = ins.regs_access()
                if any(ins.reg_name(r) == 'rsp' for r in written):
                    adjust.append(f'{ins.address:#x}')
            require(not ins.mnemonic.startswith(('rep', 'stos', 'movs')) or 'xmm' in ins.op_str,
                    f'frame slot string op {label} {ins.address:#x}')
        require(writes == row['writes'], f'frame slot writes {label}')
        require(low == row['low_pointers'], f'frame slot pointers {label}')
        require(adjust == row['rsp_writes'], f'frame slot rsp writes {label}')


class Emulator:
    """Runs short #115 routines in the shared offline interpreter (tools/x86_115.py).

    Nothing is executed natively: the interpreter decodes the pinned ELF bytes, and
    every call leaving the routine goes to a recording stub. Overlays from a control
    become interpreter byte patches.
    """

    def __init__(self, data):
        import x86_115
        self.x = x86_115
        self.image = x86_115.Image(data)
        self.relative = self.image.relative()

    def run_cancel_wrapper(self, row, overlays):
        x = self.x
        patches = {va + i: b for va, raw in overlays for i, b in enumerate(raw)}
        m = x.Machine(self.image, patches)
        m.memory.reset()
        base = x.HEAP_BASE
        book, user, keylane, copy, oids, extra, ex, journal = (base + k * 0x1000 for k in range(1, 9))
        identity = bytes(range(0x41, 0x55))  # 20-byte user identity
        m.memory.put_bytes(user, identity)
        # The oid buffer holds `capacity` qwords, of which the first `length` are live. The
        # capacity, the length and the second Vec's two counts all differ, so a load from the
        # wrong field changes the recorded events.
        buffer = [int(o, 16) for o in row['oid_buffer']]
        require(0 < row['length'] < len(buffer) and row['extra_length'] != row['extra_capacity'],
                f'emulation counts must differ {row["label"]}')
        for i, o in enumerate(buffer):
            m.memory.write(oids + 8 * i, 8, o)
        m.memory.write(copy + 0x30, 8, len(buffer))                # Vec<u64> capacity
        m.memory.write(copy + 0x38, 8, oids)                       # pointer
        m.memory.write(copy + 0x40, 8, row['length'])              # length
        m.memory.write(copy + 0x58, 8, row['extra_capacity'])      # second Vec (32-byte elements)
        m.memory.write(copy + 0x60, 8, extra)
        m.memory.write(copy + 0x68, 8, row['extra_length'])        # its next word
        names = {book: 'book', user: 'user', keylane: 'keylane', copy: 'copy', oids: 'oids',
                 extra: 'extra', ex: 'exchange', journal: 'journal'}
        events = []

        def cancel(mm):
            r = mm.regs
            who = names.get(r[x.RSI], 'other')
            if who == 'other' and m.memory.bytes_at(r[x.RSI], 20) == identity:
                who = 'user-copy'
            events.append('cancel(%s,%s,%#x,%s,%s,%d)' % (
                names.get(r[x.RDI], '%#x' % r[x.RDI]), who, r[x.RDX], names.get(r[x.RCX], '%#x' % r[x.RCX]),
                names.get(r[x.R8], '%#x' % r[x.R8]), r[x.R9] & 0xffffffff))

        def dealloc(mm):
            r = mm.regs
            events.append('dealloc(%s,%#x,%d)' % (names.get(r[x.RDI], '%#x' % r[x.RDI]), r[x.RSI],
                                                    r[x.RDX] & 0xffffffff))

        dealloc_slot = int(row['dealloc_slot'], 16)
        m.memory.statics[dealloc_slot] = self.relative[dealloc_slot]
        m.slots = {self.relative[dealloc_slot]: dealloc}
        m.calls = {int(row['callee'], 16): cancel}
        m.run(int(row['fde'], 16), {x.RDI: book, x.RSI: user, x.RDX: keylane, x.RCX: copy, x.R8: ex,
                                    x.R9: journal})
        return events


def check_emulation(packet, emulator, overlays):
    for row in packet['emulation']:
        try:
            events = emulator.run_cancel_wrapper(row, overlays)
        except emulator.x.Halt as exc:
            raise ValueError(f'emulation halted {row["label"]}: {exc}')
        require(events == row['events'], f'emulation events {row["label"]}')


def families(ctx, packet, relocs, text, refs, emulator, hashes=True):
    return [
        ('fdes', lambda: check_fdes(ctx, packet, hashes)),
        ('calls', lambda: check_calls(ctx, packet)),
        ('slot_calls', lambda: check_slot_calls(ctx, packet, relocs)),
        ('insns', lambda: check_insns(ctx, packet)),
        ('locations', lambda: check_locations(ctx, packet, relocs)),
        ('literals', lambda: check_literals(ctx, packet)),
        ('census', lambda: check_census(ctx, packet, text)),
        ('twin', lambda: check_twin(ctx, packet)),
        ('paths', lambda: check_paths(ctx, packet)),
        ('reaching', lambda: check_reaching(ctx, packet)),
        ('reciprocals', lambda: check_reciprocals(ctx, packet)),
        ('gates', lambda: check_gates(ctx, packet, refs)),
        ('import_calls', lambda: check_import_calls(ctx, packet, relocs)),
        ('frame_slots', lambda: check_frame_slots(ctx, packet)),
        ('emulation', lambda: check_emulation(packet, emulator, ctx.image.overlays)),
    ]


def check_all(ctx, packet, relocs, text, refs, emulator, hashes=True):
    for _, run in families(ctx, packet, relocs, text, refs, emulator, hashes):
        run()


def relocations(image):
    sec = [s for s in image.secs if s['name'] == '.rela.dyn'][0]
    out = {}
    for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', image.data, off)
        out[slot] = (info, addend)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--write', action='store_true', help='rewrite verification.json from this run')
    args = parser.parse_args()
    packet = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    data = args.target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet['target_sha256'], 'target SHA-256')
    require(capstone.__version__ == packet['capstone'], 'use the recorded Capstone version')
    image = Image(data)
    _, fdes = eh_frame_records(data, image.secs)
    fdes = sorted(fdes, key=lambda f: f['start'])
    relocs = relocations(image)
    text = [s for s in image.secs if s['name'] == '.text'][0]
    md = decoder()
    ranges = [(int(r['fde'], 16), int(r['fde'], 16) + 1) for r in packet['gates']]
    template = packet['gate_template']
    ranges.append((int(template['va'], 16), int(template['va'], 16) + template['range']))
    refs = RefScan(image, text, ranges, relocs)
    emulator = Emulator(data)
    check_all(Ctx(image, fdes, md), packet, relocs, text, refs, emulator)
    rejected = []
    for control in packet['controls']:
        # One overlay, or several ('patches') when codegen twins must change together.
        patches = control.get('patches') or [[control['address'], control['replacement_hex']]]
        patches = [(int(a, 16), bytes.fromhex(x)) for a, x in patches]
        for address, replacement in patches:
            require(image.get(address, len(replacement)) != replacement, 'control must change bytes')
        altered = Ctx(Image(data, patches), fdes, md)
        # Body hashes are deliberately skipped for overlays: each corruption must
        # be caught by a semantic fact family, evaluated independently.
        hits = []
        for family, run in families(altered, packet, relocs, text, refs, emulator, hashes=False):
            try:
                run()
            except ValueError as exc:
                hits.append(f'{family}: {exc}')
        require(hits, 'corruption accepted: ' + control['label'])
        require(any(h.startswith(control['expect'] + ':') for h in hits),
                f'control {control["label"]} not rejected by expected family {control["expect"]}')
        rejected.append({'label': control['label'], 'rejected_by': hits})
    summary = {
        'task': packet['task'], 'issue': packet['issue'], 'target_sha256': PIN,
        'fdes': len(packet['fdes']),
        'fde_bytes': sum(int(r['end'], 16) - int(r['start'], 16) for r in packet['fdes'].values()),
        'direct_calls': len(packet['calls']), 'slot_calls': len(packet['slot_calls']),
        'instruction_facts': len(packet['insns']),
        'location_facts': len(packet['locations']), 'census_targets': len(packet['census']),
        'twins': [[t['a'], t['b'], t['instructions'], len(t['differences'])] for t in packet['twins']],
        'literal_facts': len(packet['literals']), 'paths': len(packet['paths']),
        'reaching': len(packet['reaching']),
        'reciprocals': len(packet['reciprocals']),
        'gates': [[r['fde'], r['callers']] for r in packet['gates']],
        'gate_template_references': packet['gate_template']['sites'],
        'import_calls': len(packet['import_calls']),
        'frame_slots': len(packet['frame_slots']),
        'emulation': [[r['fde'], r['events']] for r in packet['emulation']],
        'controls_rejected': rejected,
        'scope': 'selected static facts and call edges; not runtime or whole-component equivalence',
    }
    rendered = json.dumps(summary, indent=2) + '\n'
    recorded = HERE / 'verification.json'
    if args.write:
        recorded.write_text(rendered)
    else:
        require(recorded.read_text() == rendered, 'verification.json differs from this run (use --write)')
    print(rendered, end='')


if __name__ == '__main__':
    main()
