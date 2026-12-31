#!/usr/bin/env python3
"""Verify the RE-006 node #115 modify re-placement journal and slab-slot reuse packet.

Static decoding only: nothing from the target is executed or emulated. Every
claim in records.json is re-derived from the authenticated binary; each
corruption control overlays bytes in memory and must be rejected by the
semantic checks. Adapted from RE-006-node115-modify-cancel-replace/verify.py.
"""
import argparse
import bisect
import collections
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BRANCH_STOP = {'ret', 'ud2', 'int3', 'hlt'}


def _strict_object_pairs_220_0034(pairs):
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
        self._succ = {}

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
# unless the instruction only compares it.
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
    body end a path. An indirect `jmp reg` contributes the entries of its switch
    table, resolved exactly as build_cfg resolves them (lea base; movsxd
    [base+idx*4]; jmp reg). Any other indirect jump would make the graph
    incomplete and is rejected.
    """
    if fde not in ctx._preds:
        rows, by_addr = ctx.decode(fde)
        f = ctx.fde_of(fde)
        preds = {r.address: [] for r in rows}
        tables = None
        for ins in rows:
            succ = []
            if ins.mnemonic in BRANCH_STOP:
                pass
            elif ins.group(capstone.CS_GRP_JUMP) and direct_target(ins) is None:
                if tables is None:
                    tables = build_cfg(ctx, fde)[2]
                require(ins.address in tables, f'reaching indirect jump {ins.address:#x}')
                succ.extend(tables[ins.address][1])
            elif ins.group(capstone.CS_GRP_JUMP):
                t = direct_target(ins)
                if f['start'] <= t < f['end']:
                    require(t in by_addr, f'reaching branch into an instruction {ins.address:#x}')
                    succ.append(t)
                if ins.mnemonic != 'jmp':
                    succ.append(ins.address + ins.size)
            else:
                succ.append(ins.address + ins.size)
            ctx._succ.setdefault(fde, {})[ins.address] = [s for s in succ if s in preds]
            for s in succ:
                if s in preds:
                    preds[s].append(ins.address)
        ctx._preds[fde] = preds
    return ctx._preds[fde]


def cfg_successors(ctx, fde):
    cfg_predecessors(ctx, fde)
    return ctx._succ[fde]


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
    frame-slot census of the same FDE that covers the slot; every frame pointer
    below its end that the census lists must be named, with a reason, in the
    row's reviewed_low_pointers.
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
            # Every frame pointer below the slot's end must be reviewed by name in the row.
            reviewed = set(row.get('reviewed_low_pointers', {}))
            require(any(int(c['fde'], 16) == fde and int(c['lo'], 16) <= lo and hi <= int(c['hi'], 16)
                        and set(c['low_pointers']) == reviewed for c in packet['frame_slots']),
                    f'reaching slot census {label}')
            got = reaching_definitions(ctx, fde, use, slot=(lo, hi))
        require(got == row['definitions'], f'reaching {label}')


def def_use_region(ctx, fde, defs, use):
    """Instructions on some path from one of `defs` to `use`, both ends included."""
    succ = cfg_successors(ctx, fde)
    pred = collections.defaultdict(list)
    for a, out in succ.items():
        for s in out:
            pred[s].append(a)
    fwd, work = set(), list(defs)
    while work:
        a = work.pop()
        if a in fwd:
            continue
        fwd.add(a)
        if a != use:
            work.extend(succ[a])
    bwd, work = set(), [use]
    while work:
        a = work.pop()
        if a in bwd:
            continue
        bwd.add(a)
        if a not in defs:
            work.extend(pred[a])
    return fwd & bwd


def check_scoped_slots(ctx, packet):
    """Slot reaching definitions whose pointer review is scoped to the definition-use region.

    As for a `reaching` slot row, the explicit stores that reach `use` on every path
    must be exactly `definitions` (insns facts). Instead of a whole-FDE census, every
    RSP-based pointer below the slot's end that is materialized on some path from a
    definition to the use must be reviewed by name, and the region may hold no string
    instruction. Pointers materialized elsewhere in the body are not reviewed: the row
    assumes that no callee in the region writes the slot through a pointer taken
    outside it (README, assumptions).
    """
    pinned = {(int(r['fde'], 16), int(r['address'], 16)) for r in packet['insns']}
    for row in packet['scoped_slots']:
        label, fde, use = row['label'], int(row['fde'], 16), int(row['use'], 16)
        require((fde, use) in pinned, f'scoped use not pinned {label}')
        require(row['definitions'] and all((fde, int(d, 16)) in pinned for d in row['definitions']),
                f'scoped definition not pinned {label}')
        lo = int(row['slot'][0], 16)
        hi = lo + row['slot'][1]
        got = reaching_definitions(ctx, fde, use, slot=(lo, hi))
        require(got == row['definitions'], f'scoped reaching {label}')
        _, by_addr = ctx.decode(fde)
        region = sorted(def_use_region(ctx, fde, {int(d, 16) for d in got}, use))
        low = []
        for a in region:
            ins = by_addr[a]
            require(not is_string_op(ins), f'scoped string op {label} {a:#x}')
            if ins.mnemonic == 'lea':
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP and op.mem.disp < hi:
                        low.append(f'{a:#x}:rsp+{op.mem.disp:#x}')
            elif ins.mnemonic == 'mov' and ins.op_str.endswith(', rsp'):
                low.append(f'{a:#x}:rsp')
        require(len(region) == row['region_insns'], f'scoped region size {label}')
        require(low == list(row['reviewed_region_pointers']), f'scoped region pointers {label}')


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


def check_import_calls(ctx, packet, relocs):
    """Calls through (or, with kind "mov", loads of) a GLOB_DAT/JUMP_SLOT slot bound to a named symbol."""
    dynsym = [s for s in ctx.image.secs if s['name'] == '.dynsym'][0]
    dynstr = [s for s in ctx.image.secs if s['name'] == '.dynstr'][0]
    data = ctx.image.data
    for row in packet['import_calls']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == row.get('kind', 'call') and len(mem) == 1, f'import call shape {row["label"]}')
        slot = ins.address + ins.size + mem[0].mem.disp
        require(slot == int(row['slot'], 16), f'import call slot {row["label"]}')
        r = relocs.get(slot)
        require(r is not None and (r[0] & 0xffffffff) == row['type'], f'import call relocation {row["label"]}')
        name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * (r[0] >> 32))[0]
        start = dynstr['offset'] + name_off
        require(data[start:data.index(b'\0', start)].decode() == row['symbol'], f'import call symbol {row["label"]}')


STRING_OPS = {'movsb', 'movsw', 'movsq', 'stosb', 'stosw', 'stosd', 'stosq', 'lodsb', 'lodsw', 'lodsd', 'lodsq',
              'cmpsb', 'cmpsw', 'cmpsd', 'cmpsq', 'scasb', 'scasw', 'scasd', 'scasq'}


def is_string_op(ins):
    """x86 string instructions (implicit RDI/RSI memory access); movsd counts unless it is the SSE move."""
    m = ins.mnemonic
    return m in STRING_OPS or m.startswith('rep') or (m == 'movsd' and 'xmm' not in ins.op_str)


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
            require(not is_string_op(ins), f'frame slot string op {label} {ins.address:#x}')
        require(writes == row['writes'], f'frame slot writes {label}')
        require(low == row['low_pointers'], f'frame slot pointers {label}')
        require(adjust == row['rsp_writes'], f'frame slot rsp writes {label}')


# ---------------------------------------------------------------- RSP depth and incoming-slot census

def rsp_delta(ins):
    """RSP change made by one instruction (calls return balanced), or None if not modelled."""
    m = ins.mnemonic
    if m == 'call' or m in BRANCH_STOP:
        return 0
    if m == 'push':
        return -8
    if m == 'pop':
        return 8
    _, written = ins.regs_access()
    if not any(ins.reg_name(r) == 'rsp' for r in written):
        return 0
    ops = ins.operands
    if m in ('sub', 'add') and len(ops) == 2 and ops[1].type == X86_OP_IMM and ins.op_str.startswith('rsp,'):
        return -ops[1].imm if m == 'sub' else ops[1].imm
    return None


def rsp_depths(ctx, fde, base):
    """RSP relative to its FDE-entry value, before each instruction.

    Propagated from the entry over the body's basic blocks (switch tables
    resolved); merges must agree. Blocks the graph does not reach from the entry
    (landing pads, entered by the unwinder) are seeded with `base`, the depth
    after the prologue, and the number of seeds is reported.
    """
    blocks, succ, _, unknown = build_cfg(ctx, fde)
    require(not unknown, f'incoming unresolved jump {fde:#x}')
    depth, seeds = {}, []

    def run(start, d0):
        work = [(start, d0)]
        while work:
            b, d = work.pop()
            if b in depth:
                require(depth[b] == d, f'incoming rsp depth conflict {b:#x}')
                continue
            for ins in blocks[b]:
                depth[ins.address] = d
                delta = rsp_delta(ins)
                require(delta is not None, f'incoming unmodelled rsp write {ins.address:#x}')
                d += delta
            work.extend((t, d) for t in succ[b])
    run(fde, 0)
    for b in sorted(blocks):
        if b not in depth:
            seeds.append(b)
            run(b, base)
    return depth, seeds


def check_incoming(ctx, packet):
    """No write reaches an incoming stack argument, and no frame pointer reaches the area above the frame.

    The prologue must be `pushes` pushes and `sub rsp, frame`. Every RSP-based write
    is placed by its RSP depth (relative to FDE entry); none may overlap the argument
    at entry offset `arg` (8 is the first stack argument). Every materialized RSP-based
    pointer must lie below the frame top (entry - 8 * pushes). Calls made at a depth
    other than the post-prologue depth, string instructions and landing-pad seeds are
    listed for review.
    """
    for row in packet['incoming']:
        label, fde = row['label'], int(row['fde'], 16)
        rows, _ = ctx.decode(fde)
        n, frame, arg = row['pushes'], int(row['frame'], 16), int(row['arg'], 16)
        require(all(r.mnemonic == 'push' for r in rows[:n]) and norm_text(rows[n]) == f'sub rsp, {frame:#x}',
                f'incoming prologue {label}')
        base = -(8 * n + frame)
        depth, seeds = rsp_depths(ctx, fde, base)
        top = -8 * n
        writes, high, off_base, strings = [], [], [], []
        for ins in rows:
            d = depth[ins.address]
            for i, op in enumerate(ins.operands):
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP:
                    require(op.mem.index == 0, f'incoming indexed frame access {label} {ins.address:#x}')
                    at = d + op.mem.disp
                    if ins.mnemonic == 'lea':
                        if at >= top:
                            high.append(f'{ins.address:#x}')
                    elif mem_written(ins, i, op) and at < arg + 8 and arg < at + op.size:
                        writes.append(f'{ins.address:#x}')
            if ins.mnemonic == 'mov' and ins.op_str.endswith(', rsp') and d >= top:
                high.append(f'{ins.address:#x}')
            if ins.mnemonic == 'call' and d != base:
                off_base.append(f'{ins.address:#x}:{d - base:+#x}')
            if is_string_op(ins):
                strings.append(f'{ins.address:#x}')
        got = {'writes': writes, 'high_pointers': high, 'off_base_calls': off_base,
               'string_ops': strings, 'landing_seeds': len(seeds)}
        for key, value in got.items():
            require(value == row[key], f'incoming {key} {label}')
        for use in row['uses']:
            ins = ctx.insn(fde, int(use, 16))
            mem = [op for op in ins.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP]
            require(len(mem) == 1 and depth[ins.address] + mem[0].mem.disp == arg, f'incoming use {label} {use}')


def check_dominators(ctx, packet):
    """Every path from the FDE entry to `target` executes `through` (graph cut)."""
    for row in packet['dominators']:
        label, fde = row['label'], int(row['fde'], 16)
        through, target = int(row['through'], 16), int(row['target'], 16)
        succ = cfg_successors(ctx, fde)
        require(through in succ and target in succ, f'dominator addresses {label}')

        def reach(cut):
            seen, work = set(), [fde]
            while work:
                a = work.pop()
                if a in seen or a == cut:
                    continue
                seen.add(a)
                work.extend(succ[a])
            return seen
        require(target in reach(None), f'dominator target reachable {label}')
        require(target not in reach(through), f'dominator {label}')


# ---------------------------------------------------------------- regions and whole-binary reachability

def rip_slot(ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def build_cfg(ctx, start, extra=()):
    """Basic blocks of an FDE body, with switch tables (lea base; movsxd [base+idx*4]; jmp reg)."""
    rows, _ = ctx.decode(start)
    index = {r.address: i for i, r in enumerate(rows)}
    leaders = {start} | {a for a in extra if a in index}
    bases = set()
    for i, r in enumerate(rows[:-1]):
        if r.mnemonic == 'lea' and rows[i + 1].mnemonic == 'movsxd' and '*4]' in rows[i + 1].op_str:
            if rip_slot(r) is not None:
                bases.add(rip_slot(r))
    tables = {}
    for i, r in enumerate(rows):
        if r.group(capstone.CS_GRP_JUMP) or r.mnemonic in BRANCH_STOP:
            t = direct_target(r)
            if t is not None and t in index:
                leaders.add(t)
            if i + 1 < len(rows):
                leaders.add(rows[i + 1].address)
        if r.mnemonic == 'jmp' and direct_target(r) is None and r.operands[0].type != X86_OP_MEM:
            base = None
            for j in range(i - 1, max(0, i - 12), -1):
                if rows[j].mnemonic == 'lea' and rip_slot(rows[j]) in bases:
                    base = rip_slot(rows[j])
                    break
            if base is None:
                continue
            entries = []
            for k in range(256):
                if k and base + 4 * k in bases:
                    break
                t = base + struct.unpack('<i', ctx.image.get(base + 4 * k, 4))[0]
                if t not in index:
                    break
                entries.append(t)
            tables[r.address] = (base, entries)
            leaders |= set(entries)
    blocks = {}
    for b in sorted(leaders):
        i, body = index[b], []
        while i < len(rows):
            r = rows[i]
            body.append(r)
            i += 1
            if r.group(capstone.CS_GRP_JUMP) or r.mnemonic in BRANCH_STOP:
                break
            if i < len(rows) and rows[i].address in leaders:
                break
        blocks[b] = body
    succ, unknown = {}, []
    for b, body in blocks.items():
        last, out = body[-1], []
        fall = last.address + last.size
        if last.mnemonic in BRANCH_STOP:
            pass
        elif last.mnemonic == 'jmp':
            t = direct_target(last)
            if t is None and last.address in tables:
                out = list(tables[last.address][1])
            elif t is not None and t in index:
                out = [t]
            elif t is None and rip_slot(last) is None:
                unknown.append(last.address)
        elif last.group(capstone.CS_GRP_JUMP):
            out = [direct_target(last), fall]
        else:
            out = [fall]
        succ[b] = [x for x in out if x in blocks]
    return blocks, succ, tables, unknown


def between(ctx, fde, frm, tos):
    """Blocks on some path from `frm` to one of `tos` (the `tos` blocks themselves excluded)."""
    blocks, succ, tables, unknown = build_cfg(ctx, fde, [frm] + tos)
    require(frm in blocks and all(t in blocks for t in tos), f'region boundaries {fde:#x}')
    pred = collections.defaultdict(list)
    for b, out in succ.items():
        for x in out:
            pred[x].append(b)
    fwd, stack = set(), [frm]
    while stack:
        b = stack.pop()
        if b not in fwd:
            fwd.add(b)
            stack.extend(succ[b])
    bwd, stack = set(), list(tos)
    while stack:
        b = stack.pop()
        if b not in bwd:
            bwd.add(b)
            stack.extend(pred[b])
    require(all(t in fwd for t in tos), f'region target unreachable {fde:#x}')
    return blocks, succ, tables, unknown, sorted((fwd & bwd) - set(tos))


class Reach:
    """Which functions reach a sink through direct or relocated-slot code references.

    Edges (caller FDE -> callee FDE start) come from every E8/E9 rel32, 0F 8x rel32,
    EB/7x rel8 and FF 15/FF 25 RIP slot whose R_X86_64_RELATIVE addend is an FDE
    start, when the site lies in another FDE (rel8/0F 8x) or any FDE (E8/E9/FF).
    Raw byte matches over-approximate the edge set, which only enlarges the
    ancestor set. Address-taken ancestors (a REX.W `lea reg, [rip+disp32]` or a
    relocation addend at their start) are the only ones an indirect call could enter.
    """

    def __init__(self, image, fdes, relocs, sinks):
        text = [s for s in image.secs if s['name'] == '.text'][0]
        base, raw = text['address'], image.get(text['address'], text['size'])
        import numpy as np
        buf = np.frombuffer(raw, dtype=np.uint8)
        fs = np.array([f['start'] for f in fdes], dtype=np.int64)
        fe = np.array([f['end'] for f in fdes], dtype=np.int64)
        rel = {slot: addend for slot, (info, addend) in relocs.items() if (info & 0xffffffff) == 8}

        def rel32(pos, k):
            v = (buf[pos + k].astype(np.int64) | (buf[pos + k + 1].astype(np.int64) << 8) |
                 (buf[pos + k + 2].astype(np.int64) << 16) | (buf[pos + k + 3].astype(np.int64) << 24))
            return np.where(v >= 1 << 31, v - (1 << 32), v)
        pairs = []
        for op in (0xE8, 0xE9):
            pos = np.nonzero(buf[:-6] == op)[0].astype(np.int64)
            pairs.append((pos + base, pos + base + 5 + rel32(pos, 1), False))
        pos = np.nonzero((buf[:-6] == 0x0F) & ((buf[1:-5] & 0xF0) == 0x80))[0].astype(np.int64)
        pairs.append((pos + base, pos + base + 6 + rel32(pos, 2), True))
        pos = np.nonzero((buf[:-6] == 0xEB) | ((buf[:-6] & 0xF0) == 0x70))[0].astype(np.int64)
        d8 = buf[pos + 1].astype(np.int64)
        pairs.append((pos + base, pos + base + 2 + np.where(d8 >= 128, d8 - 256, d8), True))
        slots = np.array(sorted(rel), dtype=np.int64)
        addends = np.array([rel[k] for k in sorted(rel)], dtype=np.int64)
        for modrm in (0x15, 0x25):
            pos = np.nonzero((buf[:-6] == 0xFF) & (buf[1:-5] == modrm))[0].astype(np.int64)
            slot = pos + base + 6 + rel32(pos, 2)
            k = np.clip(np.searchsorted(slots, slot), 0, len(slots) - 1)
            m = slots[k] == slot
            pairs.append(((pos + base)[m], addends[k[m]], False))
        self.edges = collections.defaultdict(set)
        for site, target, cross_only in pairs:
            ti = np.clip(np.searchsorted(fs, target), 0, len(fs) - 1)
            ok = fs[ti] == target
            ci = np.searchsorted(fs, site, side='right') - 1
            ok &= ci >= 0
            ci = np.where(ci >= 0, ci, 0)
            ok &= site < fe[ci]
            if cross_only:
                ok &= fs[ci] != target
            for c, t in zip(fs[ci][ok].tolist(), target[ok].tolist()):
                self.edges[c].add(t)
        starts = set(fs.tolist())
        m = ((buf[:-7] == 0x48) | (buf[:-7] == 0x4C)) & (buf[1:-6] == 0x8D) & ((buf[2:-5] & 0xC7) == 0x05)
        pos = np.nonzero(m)[0].astype(np.int64)
        self.lea_targets = {t for t in (pos + base + 7 + rel32(pos, 3)).tolist() if t in starts}
        self.rel_addends = {a for _, (_, a) in relocs.items()}
        rev = collections.defaultdict(set)
        for c, ts in self.edges.items():
            for t in ts:
                rev[t].add(c)
        self.sinks = set(sinks)
        self.dist = {s: 0 for s in sinks}
        queue = collections.deque(sorted(sinks))
        while queue:
            f = queue.popleft()
            for c in sorted(rev.get(f, ())):
                if c not in self.dist:
                    self.dist[c] = self.dist[f] + 1
                    queue.append(c)

    def chain(self, f):
        out = [f]
        while out[-1] not in self.sinks:
            out.append(min((t for t in self.edges[out[-1]] if t in self.dist), key=lambda t: (self.dist[t], t)))
        return [f'{x:#x}' for x in out]

    def address_taken(self):
        return sorted(f'{f:#x}' for f in self.dist if f in self.rel_addends or f in self.lea_targets)


def region_sites(ctx, reach, relocs, row):
    fde, frm, tos = int(row['fde'], 16), int(row['from'], 16), [int(t, 16) for t in row['to']]
    blocks, _, tables, unknown, inside = between(ctx, fde, frm, tos)
    require(not unknown, f'region unresolved jump {row["label"]}')
    sites = []
    for b in inside:
        for ins in blocks[b]:
            tail = ins.mnemonic == 'jmp' and ins.address not in tables and (
                direct_target(ins) is None or ctx.fde_of(direct_target(ins)) is not ctx.fde_of(fde))
            if ins.mnemonic != 'call' and not tail:
                continue
            t, slot = direct_target(ins), rip_slot(ins)
            entry = {'site': f'{ins.address:#x}'}
            if t is not None:
                entry.update(kind='direct', callee=f'{t:#x}')
            elif slot is not None and slot in relocs and (relocs[slot][0] & 0xffffffff) == 8:
                t = relocs[slot][1]
                entry.update(kind='slot', callee=f'{t:#x}')
            elif slot is not None:
                entry.update(kind='import-slot', slot=f'{slot:#x}')
            else:
                entry.update(kind='register', operand=ins.op_str)
            if t is not None:
                entry['reaches'] = reach.chain(t) if t in reach.dist else False
            sites.append(entry)
    return {'blocks': len(inside), 'tables': {f'{k:#x}': [f'{v[0]:#x}', [f'{x:#x}' for x in v[1]]]
                                              for k, v in sorted(tables.items())}, 'sites': sites}


def check_regions(ctx, packet, reach, relocs):
    for row in packet['regions']:
        got = region_sites(ctx, reach, relocs, row)
        for key in ('blocks', 'tables', 'sites'):
            require(got[key] == row[key], f'region {key} {row["label"]}')
    summary = packet['reach_summary']
    require(sorted(f'{s:#x}' for s in reach.sinks) == summary['sinks'], 'reach sinks')
    require(len(reach.dist) == summary['ancestors'], 'reach ancestor count')
    require(reach.address_taken() == summary['address_taken'], 'reach address-taken ancestors')


def check_guards(ctx, packet):
    """Cutting one CFG edge makes the listed sites unreachable from the FDE entry."""
    for row in packet['guards']:
        fde, branch, target = int(row['fde'], 16), int(row['branch'], 16), int(row['cut_to'], 16)
        ins = ctx.insn(fde, branch)
        require(norm_text(ins) == row['text'] and {direct_target(ins), ins.address + ins.size} ==
                {target, int(row['other'], 16)} and target != int(row['other'], 16), f'guard shape {row["label"]}')
        sites = [int(s, 16) for s in row['sites']]
        blocks, succ, _, unknown = build_cfg(ctx, fde, sites)
        require(not unknown, f'guard unresolved jump {row["label"]}')
        owner = [b for b, body in blocks.items() if body[-1].address == branch]
        require(len(owner) == 1 and target in succ[owner[0]], f'guard edge {row["label"]}')

        def reachable(cut):
            seen, stack = set(), [fde]
            while stack:
                b = stack.pop()
                if b in seen:
                    continue
                seen.add(b)
                stack.extend(x for x in succ[b] if not (cut and b == owner[0] and x == target))
            return seen
        require(all(s in reachable(False) for s in sites), f'guard sites reachable {row["label"]}')
        require(not any(s in reachable(True) for s in sites), f'guard sites cut {row["label"]}')


def check_str_slots(ctx, packet, relocs):
    """A RIP lea of a relocated &str: the slot's R_X86_64_RELATIVE addend is the text, slot+8 its length."""
    for row in packet['str_slots']:
        ins = ctx.insn(int(row['fde'], 16), int(row['address'], 16))
        mem = [o for o in ins.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
        require(ins.mnemonic == 'lea' and len(mem) == 1, f'str slot lea {row["label"]}')
        slot = ins.address + ins.size + mem[0].mem.disp
        require(slot == int(row['slot'], 16), f'str slot address {row["label"]}')
        r = relocs.get(slot)
        require(r is not None and (r[0] & 0xffffffff) == 8, f'str slot relocation {row["label"]}')
        length = struct.unpack('<Q', ctx.image.get(slot + 8, 8))[0]
        text = ctx.image.get(r[1], length).decode('utf-8', 'replace')
        require(text == row['text'], f'str slot text {row["label"]}')


def check_unreachable(ctx, packet):
    """No CFG path (fallthrough, direct jumps, resolved switch tables) leads from `from` to `to`."""
    for row in packet['unreachable']:
        fde, frm, to = int(row['fde'], 16), int(row['from'], 16), int(row['to'], 16)
        succ = cfg_successors(ctx, fde)
        require(frm in succ and to in succ, f'unreachable addresses {row["label"]}')
        seen, work = set(), [frm]
        while work:
            a = work.pop()
            if a in seen:
                continue
            seen.add(a)
            work.extend(succ[a])
        require(to not in seen, f'unreachable {row["label"]}')


# ---------------------------------------------------------------- indirect dispatch in the region-callee closure

SSE_MOVES = frozenset({'movups', 'movaps', 'movdqu', 'movdqa', 'movq', 'movsd', 'movupd', 'movapd'})
REG_OF = {name: fam for fam, names in FAMILY.items() for name in names}


class Values:
    """All-path intraprocedural value terms of call and jump targets (static, cycle-safe).

    A term names where a register or a stack qword gets its value on every path to a
    use: an incoming argument ('arg'), a callee's return ('ret'), a RIP-relative load
    ('rip-load') or address ('addr'), a frame address ('stack-addr'), a load through
    another term ('load'), a stack store ('stack'), or an opaque instruction ('other').
    Calls define the caller-saved registers; callee-saved ones are assumed preserved.
    An indirect jump that is not a switch table ends a path (it leaves the function).
    A definition reached again on the same search path contributes nothing ('cycle').
    """

    def __init__(self, ctx):
        self.ctx = ctx
        self.preds, self.tables = {}, {}
        self.on_path = set()

    def cfg(self, fde):
        if fde not in self.preds:
            rows, by_addr = self.ctx.decode(fde)
            f = self.ctx.fde_of(fde)
            require(sum(r.size for r in rows) == f['end'] - f['start'], f'linear decode covers FDE {fde:#x}')
            tables = build_cfg(self.ctx, fde)[2]
            preds = {r.address: [] for r in rows}
            for ins in rows:
                succ = []
                if ins.mnemonic in BRANCH_STOP:
                    pass
                elif ins.group(capstone.CS_GRP_JUMP):
                    t = direct_target(ins)
                    if t is None:
                        succ.extend(tables.get(ins.address, (None, []))[1])
                    else:
                        if f['start'] <= t < f['end'] and t in by_addr:
                            succ.append(t)
                        if ins.mnemonic != 'jmp':
                            succ.append(ins.address + ins.size)
                else:
                    succ.append(ins.address + ins.size)
                for s in succ:
                    if s in preds:
                        preds[s].append(ins.address)
            self.preds[fde], self.tables[fde] = preds, tables
        return self.preds[fde]

    def defs(self, fde, use, reg=None, slot=None):
        """Definitions of a register family or an RSP-relative qword reaching `use`.

        For a slot, None means RSP moves on a searched path (calls excepted)."""
        by_addr = self.ctx.decode(fde)[1]
        preds = self.cfg(fde)
        out, seen, work = set(), set(), list(preds[use])
        if use == fde:
            out.add('entry')
        while work:
            a = work.pop()
            if a in seen:
                continue
            seen.add(a)
            ins = by_addr[a]
            if reg is not None:
                hit = (ins.mnemonic == 'call' and reg in CALLER_SAVED) or writes_reg(ins, [reg])
            else:
                if ins.mnemonic != 'call':
                    _, written = ins.regs_access()
                    if any(ins.reg_name(r) == 'rsp' for r in written):
                        return None
                hit = ins.mnemonic != 'lea' and writes_stack(ins, slot, slot + 8)
            if hit:
                out.add(a)
                continue
            if a == fde:
                out.add('entry')
            work.extend(preds[a])
        return sorted(out, key=lambda d: -1 if d == 'entry' else d)

    def reg(self, fde, at, reg, depth=0):
        key = (fde, at, reg)
        if key in self.on_path:
            return [('cycle',)]
        if depth > 12:
            return [('deep',)]
        self.on_path.add(key)
        try:
            by_addr = self.ctx.decode(fde)[1]
            return [('arg', reg) if d == 'entry' else self.define(fde, by_addr[d], reg, depth)
                    for d in self.defs(fde, at, reg=reg)]
        finally:
            self.on_path.discard(key)

    def mem(self, fde, ins, op, depth, extra=0):
        m = op.mem
        if m.base == X86_REG_RIP:
            return ('rip-load', ins.address + ins.size + m.disp + extra)
        if m.base == X86_REG_RSP and m.index == 0:
            lo = m.disp + extra
            ds = self.defs(fde, ins.address, slot=lo)
            if ds is None:
                return ('other', 'stack slot with moving rsp')
            by_addr = self.ctx.decode(fde)[1]
            return ('stack', lo, [('arg', f'stack+{lo:#x}') if d == 'entry' else self.store(fde, by_addr[d], lo, depth + 1)
                                  for d in ds])
        base = REG_OF.get(ins.reg_name(m.base)) if m.base else None
        if m.base and base is None:
            return ('other', f'load base {ins.reg_name(m.base)}')
        return ('load', self.reg(fde, ins.address, base, depth + 1) if base else [('none',)], m.disp + extra,
                bool(m.index))

    def store(self, fde, st, lo, depth):
        ops = st.operands
        dst = ops[0]
        if st.mnemonic == 'mov' and len(ops) == 2 and dst.type == X86_OP_MEM and dst.mem.disp == lo and dst.size == 8:
            if ops[1].type == X86_OP_REG and REG_OF.get(st.reg_name(ops[1].reg)):
                return ('copy', self.reg(fde, st.address, REG_OF[st.reg_name(ops[1].reg)], depth + 1))
            if ops[1].type == X86_OP_IMM:
                return ('imm', ops[1].imm)
        if st.mnemonic in SSE_MOVES and dst.type == X86_OP_MEM and ops[1].type == X86_OP_REG:
            off, xr = lo - dst.mem.disp, st.reg_name(ops[1].reg)
            rows, by_addr = self.ctx.decode(fde)
            preds = self.cfg(fde)
            seen, work, srcs = set(), list(preds[st.address]), []
            while work:
                a = work.pop()
                if a in seen:
                    continue
                seen.add(a)
                ins = by_addr[a]
                _, written = ins.regs_access()
                if ins.mnemonic == 'call' or any(ins.reg_name(r) == xr for r in written):
                    if ins.mnemonic in SSE_MOVES and len(ins.operands) == 2 and ins.operands[1].type == X86_OP_MEM:
                        srcs.append(self.mem(fde, ins, ins.operands[1], depth + 1, extra=off))
                    else:
                        srcs.append(('other', f'xmm {ins.mnemonic}'))
                    continue
                if a == fde:
                    srcs.append(('arg', xr))
                work.extend(preds[a])
            return ('copy', srcs)
        return ('other', f'store {st.mnemonic}')

    def define(self, fde, ins, reg, depth):
        m, ops = ins.mnemonic, ins.operands
        if m == 'call':
            return ('ret', direct_target(ins))
        if m in ('mov', 'movabs') and len(ops) == 2 and ops[0].type == X86_OP_REG:
            s = ops[1]
            if s.type == X86_OP_REG:
                name = ins.reg_name(s.reg)
                if name == 'rsp':
                    return ('stack-addr', 0)
                if REG_OF.get(name):
                    return ('copy', self.reg(fde, ins.address, REG_OF[name], depth + 1))
            if s.type == X86_OP_MEM:
                return self.mem(fde, ins, s, depth)
            if s.type == X86_OP_IMM:
                return ('imm', s.imm)
        if m == 'lea' and len(ops) == 2:
            s = ops[1].mem
            if s.base == X86_REG_RIP:
                return ('addr', ins.address + ins.size + s.disp)
            if s.base == X86_REG_RSP and s.index == 0:
                return ('stack-addr', s.disp)
        regs = [REG_OF.get(ins.reg_name(o.reg)) for o in ops if o.type == X86_OP_REG]
        if None in regs:
            return ('other', m)
        if m.startswith('cmov') and len(ops) == 2 and ops[0].type == X86_OP_REG:
            new = (self.reg(fde, ins.address, regs[1], depth + 1) if ops[1].type == X86_OP_REG
                   else [self.mem(fde, ins, ops[1], depth)])
            return ('copy', self.reg(fde, ins.address, reg, depth + 1) + new)
        if m == 'add' and len(ops) == 2 and len(regs) == 2:
            return ('add', self.reg(fde, ins.address, regs[0], depth + 1), self.reg(fde, ins.address, regs[1], depth + 1))
        if m == 'movsxd' and ops[1].type == X86_OP_MEM and ops[1].mem.scale == 4 and ops[1].mem.base:
            b = REG_OF.get(ins.reg_name(ops[1].mem.base))
            if b is not None:
                return ('entry32', self.reg(fde, ins.address, b, depth + 1))
        return ('other', m)


def term_leaves(terms):
    for t in terms:
        if t[0] == 'copy':
            yield from term_leaves(t[1])
        elif t[0] == 'stack':
            yield from term_leaves(t[2])
        elif t[0] != 'cycle':
            yield t


def relative_table(vals, ctx, fde, leaf):
    """Base of a relative jump table: add(movsxd [T + i*4], T) with T a RIP address on every path."""
    if leaf[0] != 'add':
        return None
    sides = [list(term_leaves(leaf[1])), list(term_leaves(leaf[2]))]
    for a, b in (sides, sides[::-1]):
        bases = {x[1] for x in b if x[0] == 'addr'}
        loads = [x for x in a if x[0] == 'entry32']
        if len(bases) == 1 and len(b) == len([x for x in b if x[0] == 'addr']) and loads and len(loads) == len(a):
            inner = {x[1] for e in loads for x in term_leaves(e[1]) if x[0] == 'addr'}
            if inner == bases and all(x[0] == 'addr' for e in loads for x in term_leaves(e[1])):
                return next(iter(bases))
    return None


def slot_meaning(relocs_all, syms, image, slot):
    r = relocs_all.get(slot)
    if r is None:
        sec = [s['name'] for s in image.secs if s['address'] and s['address'] <= slot < s['address'] + s['size']]
        return f'runtime:{sec[0] if sec else "?"}'
    info, addend = r
    return f'fn:{addend:#x}' if (info & 0xffffffff) == 8 else f'import:{syms[info >> 32]}'


def classify_leaf(leaf, slot_of):
    """('static', text) or ('dynamic', class, displacement-or-None)."""
    k = leaf[0]
    if k == 'addr':
        return [('static', f'fn:{leaf[1]:#x}')]
    if k == 'rip-load':
        return [('static', f'slot:{leaf[1]:#x}={slot_of(leaf[1])}')]
    if k == 'load':
        out = []
        if leaf[3]:
            return [('dynamic', 'load-indexed', None)]
        for b in term_leaves(leaf[1]):
            if b[0] == 'addr':
                out.append(('static', f'slot:{b[1] + leaf[2]:#x}={slot_of(b[1] + leaf[2])}'))
            elif b[0] == 'rip-load' and slot_of(b[1]).startswith('fn:'):
                vt = int(slot_of(b[1])[3:], 16)
                out.append(('static', f'slot:{vt + leaf[2]:#x}={slot_of(vt + leaf[2])}'))
            elif b[0] == 'stack-addr':
                out.append(('dynamic', 'fnptr:frame', None))
            else:
                out.append(('dynamic', f'load:{b[0]}', leaf[2]))
        return out
    return [('dynamic', f'fnptr:{k}', None)]


def materialized(image, text, relocs_all):
    """Every RIP-relative lea target in .text (any REX, decoded or not) and every relocation addend."""
    import numpy as np
    base, size = text['address'], text['size']
    buf = np.frombuffer(image.get(base, size), dtype=np.uint8)
    out = set()
    for plain in (False, True):
        if plain:
            m = (buf[:-6] == 0x8D) & ((buf[1:-5] & 0xC7) == 0x05)
            pos = np.nonzero(m)[0].astype(np.int64) - 1
        else:
            m = ((buf[:-7] & 0xF8) == 0x48) & (buf[1:-6] == 0x8D) & ((buf[2:-5] & 0xC7) == 0x05)
            pos = np.nonzero(m)[0].astype(np.int64)
        pos = pos[pos >= 0]
        d = (buf[pos + 3].astype(np.int64) | buf[pos + 4].astype(np.int64) << 8 |
             buf[pos + 5].astype(np.int64) << 16 | buf[pos + 6].astype(np.int64) << 24)
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        out.update((pos + base + 7 + d).tolist())
    out.update(addend for _, addend in relocs_all.values())
    return out


def rip_references(ctx, text, wanted):
    """Decoded instructions in .text whose RIP-relative operand addresses one of `wanted`."""
    import numpy as np
    base, size = text['address'], text['size']
    buf = np.frombuffer(ctx.image.get(base, size), dtype=np.uint8)
    lo, hi = min(wanted), max(wanted)
    found = set()
    step = 1 << 24
    for start in range(0, size - 4, step):
        p = np.arange(start, min(size - 4, start + step), dtype=np.int64)
        d = (buf[p].astype(np.int64) | buf[p + 1].astype(np.int64) << 8 | buf[p + 2].astype(np.int64) << 16 |
             buf[p + 3].astype(np.int64) << 24)
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        for k in (0, 1, 2, 4):
            ea = base + p + 4 + k + d
            m = (ea >= lo) & (ea <= hi)
            found.update(zip((p[m] + base).tolist(), ea[m].tolist()))
    rows = set()
    for at, ea in found:
        if ea not in wanted:
            continue
        f = ctx.fde_of(at)
        if f is None:
            rows.add((at, 0, 'outside every FDE'))
            continue
        for ins in ctx.decode(f['start'])[0]:
            if ins.address < at < ins.address + ins.size:
                if rip_slot(ins) == ea:
                    rows.add((ins.address, f['start'], norm_text(ins)))
                break
    return sorted(rows)


def all_relocations(image):
    out = {}
    for name in ('.rela.dyn', '.rela.plt'):
        sec = [s for s in image.secs if s['name'] == name][0]
        for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', image.data, off)
            out[slot] = (info, addend)
    return out


def dynamic_symbols(image):
    sym = [s for s in image.secs if s['name'] == '.dynsym'][0]
    names = [s for s in image.secs if s['name'] == '.dynstr'][0]
    out = []
    for off in range(sym['offset'], sym['offset'] + sym['size'], 24):
        name = struct.unpack_from('<I', image.data, off)[0]
        end = image.data.index(b'\0', names['offset'] + name)
        out.append(image.data[names['offset'] + name:end].decode())
    return out


def indirect_materializations(ctx, packet, reach, text):
    """Where the 16 address-taken ancestors and their slot rows are materialized in the whole binary."""
    spec = packet['indirect']
    relocs_all = all_relocations(ctx.image)
    syms = dynamic_symbols(ctx.image)
    mat = materialized(ctx.image, text, relocs_all)
    targets = set(reach.address_taken())
    wanted = {int(a, 16) for a in targets}
    rows_of = {}
    for row in spec['slots']:
        slot = int(row['slot'], 16)
        first = int(row['first_row'], 16)
        require(slot_meaning(relocs_all, syms, ctx.image, slot) == f'fn:{row["function"]}' and row['function'] in targets,
                f'indirect slot {row["slot"]}')
        header = []
        for va in range(first, slot, 8):
            r = relocs_all.get(va)
            header.append(f'R{r[1]:#x}' if r and (r[0] & 0xffffffff) == 8 else
                          'reloc' if r else f'{struct.unpack("<Q", ctx.image.get(va, 8))[0]:#x}')
        require(header == row['header'], f'indirect slot header {row["slot"]}')
        rows_of[slot] = set(range(first, slot + 8, 8))
        wanted |= rows_of[slot]
    refs = rip_references(ctx, text, wanted)
    data_refs = sorted((slot, info & 0xffffffff, addend) for slot, (info, addend) in relocs_all.items() if addend in wanted)
    got = [s for s in ctx.image.secs if s['name'] == '.got'][0]
    return {
        'relocs_all': relocs_all, 'syms': syms, 'mat': mat, 'targets': targets, 'rows_of': rows_of,
        'address_taken_equals_materialized': sorted(f'{a:#x}' for a in reach.dist if a in mat) == sorted(targets),
        'materializations': [{'site': f'{a:#x}', 'fde': f'{f:#x}', 'insn': t} for a, f, t in refs],
        'data_references': [{'slot': f'{s:#x}', 'type': t, 'addend': f'{a:#x}'} for s, t, a in data_refs],
        'interior_materialized': sorted(f'{a:#x}' for a in mat for s, rows in rows_of.items()
                                        if a in rows and a != min(rows)),
        'materialized_in_got': sorted(f'{a:#x}' for a in mat if got['address'] <= a < got['address'] + got['size']),
    }


def indirect_closure(ctx, packet, reach, text, m):
    """Closure of the region callees, census of its indirect transfers and the dynamic residual."""
    relocs_all, syms, mat, targets, rows_of = m['relocs_all'], m['syms'], m['mat'], m['targets'], m['rows_of']

    def slot_of(slot):
        return slot_meaning(relocs_all, syms, ctx.image, slot)

    vals = Values(ctx)
    callees = sorted({int(s['callee'], 16) for r in packet['regions'] for s in r['sites'] if 'callee' in s})
    starts = set(ctx.starts)
    closure, work, sites, added = set(), list(callees), [], set()
    while work:
        f = work.pop()
        if f in closure:
            continue
        closure.add(f)
        succ = set(reach.edges.get(f, ()))
        rows, _ = ctx.decode(f)
        vals.cfg(f)
        for ins in rows:
            if ins.mnemonic not in ('call', 'jmp') or direct_target(ins) is not None:
                continue
            slot = rip_slot(ins)
            if slot is not None:
                res, kind = [('static', f'slot:{slot:#x}={slot_of(slot)}')], 'rip-slot'
            elif ins.mnemonic == 'jmp' and ins.address in vals.tables[f]:
                table = vals.tables[f][ins.address]
                res, kind = [('static', f'switch:{table[0]:#x}:{len(table[1])}')], 'switch'
            else:
                op = ins.operands[0]
                terms = ([vals.mem(f, ins, op, 0)] if op.type == X86_OP_MEM
                         else vals.reg(f, ins.address, REG_OF[ins.reg_name(op.reg)]))
                leaves = list(term_leaves(terms)) or [('none-found',)]
                table = relative_table(vals, ctx, f, leaves[0]) if ins.mnemonic == 'jmp' and len(leaves) == 1 else None
                if table is not None:
                    entries = []
                    for k in range(512):
                        t = table + struct.unpack('<i', ctx.image.get(table + 4 * k, 4))[0]
                        if not (ctx.fde_of(f)['start'] <= t < ctx.fde_of(f)['end'] and t in ctx.decode(f)[1]):
                            break
                        entries.append(t)
                    require(entries, f'relative table entries {ins.address:#x}')
                    res, kind = [('static', f'switch:{table:#x}:{len(entries)}')], 'switch'
                else:
                    res = [x for leaf in leaves for x in classify_leaf(leaf, slot_of)]
                    kind = f'{ins.mnemonic}-{"mem" if op.type == X86_OP_MEM else "reg"}'
            for r in res:
                if r[0] == 'static':
                    target = r[1].split('=')[-1]
                    if target.startswith('fn:') and int(target[3:], 16) in starts:
                        succ.add(int(target[3:], 16))
                        if int(target[3:], 16) not in reach.edges.get(f, ()):
                            added.add(int(target[3:], 16))
            sites.append((ins.address, f, kind, sorted(set(res))))
        work.extend(s for s in succ if s in starts)
    sites.sort()
    tslots = sorted(rows_of)
    hits, residual = [], []
    for at, f, kind, res in sites:
        dyn = []
        for r in res:
            if r[0] == 'static':
                parts = r[1].split('=')
                if parts[0].startswith('slot:') and int(parts[0][5:], 16) in set().union(*rows_of.values()):
                    hits.append((at, r[1]))
                if parts[-1].startswith('fn:') and f'{int(parts[-1][3:], 16):#x}' in targets:
                    hits.append((at, r[1]))
            else:
                compat = ([f'{s:#x}' for s in tslots if s - r[2] in mat] if r[2] is not None else ['any'])
                dyn.append([r[1], r[2], compat])
        if dyn:
            residual.append({'site': f'{at:#x}', 'fde': f'{f:#x}', 'kind': kind, 'dynamic': sorted(dyn, key=str)})
    canon = json.dumps([[f'{a:#x}', f'{f:#x}', k, [list(map(str, x)) for x in r]] for a, f, k, r in sites],
                       separators=(',', ':'))
    return {
        'closure_fdes': len(closure),
        'added_by_static_indirect': sorted(f'{a:#x}' for a in added),
        'ancestors_in_closure': sorted(f'{a:#x}' for a in closure if a in reach.dist),
        'site_counts': dict(sorted(collections.Counter(k for _, _, k, _ in sites).items())),
        'sites_sha256': hashlib.sha256(canon.encode()).hexdigest(),
        'materialized_in_closure': sorted(x['site'] for x in m['materializations'] if int(x['fde'], 16) in closure),
        'static_hits': [[f'{a:#x}', t] for a, t in hits],
        'residual': residual,
    }


def check_indirect(ctx, packet, reach, text):
    spec = packet['indirect']
    m = indirect_materializations(ctx, packet, reach, text)
    require(m['address_taken_equals_materialized'], 'indirect address-taken set')
    for key in ('materializations', 'data_references'):
        require(m[key] == spec[key], f'indirect {key}')
    require(not m['interior_materialized'] and not m['materialized_in_got'], 'indirect interior pointers')
    got = indirect_closure(ctx, packet, reach, text, m)
    for key in ('closure_fdes', 'added_by_static_indirect', 'ancestors_in_closure', 'site_counts',
                'sites_sha256', 'residual'):
        require(got[key] == spec[key], f'indirect {key}')
    require(not got['materialized_in_closure'], 'indirect materialized in closure')
    require(not got['static_hits'], f'indirect static hits {got["static_hits"]}')
    require(not set(got['ancestors_in_closure']) & set(packet['reach_summary']['address_taken']),
            'indirect address-taken ancestor in closure')
    got.update({k: m[k] for k in ('materializations', 'data_references')})
    return got


def indirect_summary(got):
    residual = got['residual']
    open_sites = [r for r in residual if any(d[2] for d in r['dynamic'])]
    return {
        'closure_fdes': got['closure_fdes'],
        'site_counts': got['site_counts'],
        'sites_sha256': got['sites_sha256'],
        'materializations': len(got['materializations']),
        'data_references': len(got['data_references']),
        'dynamic_sites': len(residual),
        'dynamic_fdes': len({r['fde'] for r in residual}),
        'excluded_by_displacement': len(residual) - len(open_sites),
        'open_sites': len(open_sites),
        'open_fdes': len({r['fde'] for r in open_sites}),
        'open_function_pointer_sites': len([r for r in open_sites if any(d[2] == ['any'] for d in r['dynamic'])]),
    }


FAMILIES = ('fdes', 'calls', 'slot_calls', 'insns', 'census', 'paths', 'reaching', 'import_calls',
            'frame_slots', 'incoming', 'dominators', 'regions', 'guards', 'literals', 'reciprocals',
            'str_slots', 'unreachable', 'scoped_slots')


def families(ctx, packet, relocs, text, reach, hashes=True, indirect=True):
    run = {
        'fdes': lambda: check_fdes(ctx, packet, hashes),
        'calls': lambda: check_calls(ctx, packet),
        'slot_calls': lambda: check_slot_calls(ctx, packet, relocs),
        'insns': lambda: check_insns(ctx, packet),
        'census': lambda: check_census(ctx, packet, text),
        'paths': lambda: check_paths(ctx, packet),
        'reaching': lambda: check_reaching(ctx, packet),
        'import_calls': lambda: check_import_calls(ctx, packet, relocs),
        'frame_slots': lambda: check_frame_slots(ctx, packet),
        'incoming': lambda: check_incoming(ctx, packet),
        'dominators': lambda: check_dominators(ctx, packet),
        'regions': lambda: check_regions(ctx, packet, reach, relocs),
        'guards': lambda: check_guards(ctx, packet),
        'literals': lambda: check_literals(ctx, packet),
        'reciprocals': lambda: check_reciprocals(ctx, packet),
        'str_slots': lambda: check_str_slots(ctx, packet, relocs),
        'unreachable': lambda: check_unreachable(ctx, packet),
        'scoped_slots': lambda: check_scoped_slots(ctx, packet),
        'indirect': lambda: check_indirect(ctx, packet, reach, text),
    }
    names = FAMILIES + (('indirect',) if indirect else ())
    return [(name, run[name]) for name in names]


def relocations(image):
    sec = [s for s in image.secs if s['name'] == '.rela.dyn'][0]
    out = {}
    for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
        slot, info, addend = struct.unpack_from('<QQq', image.data, off)
        out[slot] = (info, addend)
    return out


def setup(target, packet):
    data = target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet['target_sha256'], 'target SHA-256')
    require(capstone.__version__ == packet['capstone'], 'use the recorded Capstone version')
    image = Image(data)
    _, fdes = eh_frame_records(data, image.secs)
    fdes = sorted(fdes, key=lambda f: f['start'])
    relocs = relocations(image)
    text = [s for s in image.secs if s['name'] == '.text'][0]
    reach = Reach(image, fdes, relocs, [int(s, 16) for s in packet['reach_summary']['sinks']])
    return data, image, fdes, relocs, text, reach


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', type=Path, default=ROOT / 'artifacts/node/115/hl-node')
    parser.add_argument('--write', action='store_true', help='rewrite verification.json from this run')
    args = parser.parse_args()
    packet = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    data, image, fdes, relocs, text, reach = setup(args.target, packet)
    md = decoder()
    results = {name: run() for name, run in families(Ctx(image, fdes, md), packet, relocs, text, reach)}
    rejected = []
    for control in packet['controls']:
        patches = [(int(a, 16), bytes.fromhex(x)) for a, x in control['patches']]
        for address, replacement in patches:
            require(image.get(address, len(replacement)) != replacement, 'control must change bytes')
        altered = Ctx(Image(data, patches), fdes, md)
        # Body hashes are skipped for overlays: each corruption must be caught by a
        # semantic fact family. The whole-binary reachability graph is built once from
        # the authenticated image; region call sites are re-decoded from the overlay.
        hits = []
        # The indirect census takes minutes; it runs only for the controls aimed at it.
        for family, run in families(altered, packet, relocs, text, reach, hashes=False,
                                    indirect=control['expect'] == 'indirect'):
            try:
                run()
            except ValueError as exc:
                hits.append(f'{family}: {exc}')
        require(any(h.startswith(control['expect'] + ':') for h in hits),
                f'control {control["label"]} not rejected by expected family {control["expect"]}: {hits}')
        rejected.append({'label': control['label'], 'rejected_by': hits})
    summary = {
        'task': packet['task'], 'issue': packet['issue'], 'target_sha256': PIN,
        'fdes': len(packet['fdes']),
        'fde_bytes': sum(int(r['end'], 16) - int(r['start'], 16) for r in packet['fdes'].values()),
        'counts': {name: len(packet[name]) for name in FAMILIES if name != 'fdes'},
        'incoming': [[r['label'], r['writes'], r['high_pointers'], r['off_base_calls'], r['landing_seeds']]
                     for r in packet['incoming']],
        'regions': [[r['label'], r['blocks'], len(r['sites']), [s['site'] for s in r['sites'] if s.get('reaches')]]
                    for r in packet['regions']],
        'reach_summary': packet['reach_summary'],
        'indirect': indirect_summary(results['indirect']),
        'controls_rejected': rejected,
        'scope': 'selected static facts, CFG regions, direct/relocated call reachability and a census of '
                 'the indirect transfers in the region-callee closure; not runtime, the types of dynamic '
                 'pointers, or whole-component equivalence',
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
