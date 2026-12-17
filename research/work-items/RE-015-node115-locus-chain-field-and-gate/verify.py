#!/usr/bin/env python3
"""RE-015 node #115: the Locus `chn` decode paths and the +0x72 gated-set gate.

Re-derives every claim in this packet's README from the pinned ELF only. Never executes the capture;
reads it as data and decodes with Capstone. Authenticates the full SHA-256 before parsing.

Facts established here (observations):
  * 0x2fc21d0 is the `struct Locus with 16 elements` sequence visitor that 0x332c430 runs over a raw
    byte payload (u16 big-endian length read at 0x332dd35, byte iterator {start, end, 0} at rsp+0x1c70,
    call at 0x332dd91, the only call to 0x2fc21d0 binary-wide). It never yields a Locus: an empty
    payload exits through invalid_length(0); element 0's decoder 0x421da60 and element 5's (`chn`)
    decoder 0x467f840 are straight-line invalid_type(Unexpected::Unsigned(byte), ..) builders whose
    only returning path goes through 0x3046740, which stores error tag 6. The final assembly
    (0x2fc302f..0x2fc32b3, incl. the +0xb9a store 0x2fc32ad) is reachable only through element 0's
    and element 5's success edges, neither of which can be taken.
  * The live MessagePack Locus decoder 0x332c430 decodes `chn` through 0x2f35c20 in its named-map arm
    (0x332d195 -> [rsp+0xf] -> 0x3330c3e) and its positional element 5 (0x332f373 -> r14b -> 0x3331687),
    both storing stack +0x280a = Locus base rsp+0x1c70 + 0xb9a; 0xba0 bytes are copied at 0x333170b
    (array path) and to the output at 0x332e02a, both through the memcpy GLOB_DAT slot 0x64df508.
  * Twin node-run poll futures 0x2aeaef0 and 0x2cb6500 copy the byte +0x70 -> +0x72 in state 0, then
    read the gated set 0x64fdbb0 only on the fall-through of `cmp byte [rbx+0x72], 3; jne`: the only
    edge into the gated/cold blocks is that fall-through, and all 12 RIP-relative references to
    [0x64fdbb0, 0x64fdbd0) binary-wide lie in those blocks.
  * The +0x70 byte is written by the shapers 0x2ae41e0 / 0x2cde430 from record +0x90, which 0x564cce0
    (slot 0x64e73c8) stores from the exact `chain` value names Local/Sandbox/Testnet/Mainnet -> 0..3.
  * Eight mutated in-memory copies must each fail a named check (negative controls).
"""
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records, fde_extents  # noqa: E402
from foundation_lsda_call_site import decode_lsda  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN = ROOT / 'artifacts/node/115/hl-node'
RECORDS = Path(__file__).resolve().parent / 'records.json'


def load():
    d = BIN.read_bytes()
    if hashlib.sha256(d).hexdigest() != SHA:
        raise SystemExit('digest mismatch: not node #115')
    return d


class Image:
    """Section, FDE, LSDA and relocation views. `base` reuses the metadata of an authenticated image
    for an in-memory mutated copy (mutations only touch .text/.rodata bytes, never the tables)."""

    def __init__(self, data, base=None):
        self.data = data
        if base is not None:
            for k in ('secs', 'rows', 'starts', 'rel', 'glob', 'lsda'):
                setattr(self, k, getattr(base, k))
            return
        self.secs = sections(data)
        _, ordered, _ = fde_extents(data)
        rows = sorted({(f['start'], f['end']) for f in ordered if f['section'] == '.text'})
        self.rows = rows
        self.starts = [r[0] for r in rows]
        _, fdes = eh_frame_records(data, self.secs)
        self.lsda = {f['start']: f['lsda'] for f in fdes if f['lsda']}
        self.rel, self.glob = {}, {}
        dynsym = self.sec('.dynsym')
        dynstr = self.sec('.dynstr')
        s = self.sec('.rela.dyn')
        for i in range(s['size'] // 24):
            o, info, add = struct.unpack_from('<QQq', data, s['offset'] + 24 * i)
            kind, sym = info & 0xffffffff, info >> 32
            if kind == 8:
                self.rel[o] = add
            elif kind == 6:
                name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * sym)[0]
                end = data.index(b'\0', dynstr['offset'] + name_off)
                self.glob[o] = data[dynstr['offset'] + name_off:end].decode()

    def sec(self, name):
        return next(x for x in self.secs if x['name'] == name)

    def sec_of(self, va):
        for s in self.secs:
            if s['address'] and s['address'] <= va < s['address'] + s['size']:
                return s
        return None

    def off(self, va):
        s = self.sec_of(va)
        return None if s is None or s['type'] == 8 else s['offset'] + va - s['address']

    def q(self, va):
        if va in self.rel:
            return self.rel[va]
        o = self.off(va)
        return struct.unpack_from('<Q', self.data, o)[0] if o is not None else None

    def cstr(self, va, n):
        o = self.off(va)
        return self.data[o:o + n] if o is not None else None

    def fde_of(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        for j in range(i, max(-1, i - 64), -1):
            s, e = self.rows[j]
            if s <= va < e:
                return (s, e)
        return None

    def dis(self, start, end):
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        md.syntax = capstone.CS_OPT_SYNTAX_INTEL
        o = self.off(start)
        return list(md.disasm(self.data[o:o + end - start], start))

    def insns(self, fde):
        return {i.address: i for i in self.dis(*fde)}

    def landing_pads(self, fde):
        lsda = self.lsda.get(fde[0])
        if lsda is None:
            return []
        g = self.sec('.gcc_except_table')
        blob = self.data[g['offset']:g['offset'] + g['size']]
        rec = decode_lsda(blob, lsda, g['address'])
        if rec['header']['lpstart_encoding'] != 0xff:
            raise ValueError('LPStart present; not modelled')
        pads = {fde[0] + int(s['landing_pad'], 16) for s in rec['call_sites']
                if s['landing_pad'] is not None and int(s['landing_pad'], 16)}
        return sorted(pads)

    @staticmethod
    def ript(i):
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                return i.address + i.size + op.mem.disp
        return None

    def call_census(self, target):
        """Every E8/E9 rel32 in .text that lands on `target`, plus RELATIVE relocations naming it."""
        t = self.sec('.text')
        tb = self.data[t['offset']:t['offset'] + t['size']]
        hits = []
        for m in re.finditer(rb'[\xe8\xe9]', tb):
            p = m.start()
            if p + 5 > len(tb):
                break
            if t['address'] + p + 5 + struct.unpack_from('<i', tb, p + 1)[0] == target:
                hits.append(t['address'] + p)
        return hits, sorted(o for o, a in self.rel.items() if a == target)


def jump_table(img, fde, ins, order, a):
    """Resolve `lea B,[rip+T]; movsxd R,[B+X*4]; add R,B; jmp R` and return (T, targets).
    Entries are read while they land on an instruction start inside the FDE (cap 512), which can only
    over-approximate the real table: extra edges make every unreachability check stricter."""
    j = ins[a]
    reg = j.operands[0].reg
    k = order.index(a)
    base = table = None
    for i in reversed(order[max(0, k - 12):k]):
        x = ins[i]
        ops = x.operands
        if x.mnemonic == 'add' and ops[0].type == x86.X86_OP_REG and ops[0].reg == reg and ops[1].type == x86.X86_OP_REG:
            base = ops[1].reg
        elif (x.mnemonic == 'lea' and base is not None and ops[0].type == x86.X86_OP_REG and ops[0].reg == base
              and img.ript(x) is not None):
            table = img.ript(x)
            break
    if table is None:
        raise ValueError(f'unresolved indirect jump at {a:#x}')
    out = []
    for n in range(512):
        t = table + struct.unpack_from('<i', img.data, img.off(table) + 4 * n)[0]
        if not (fde[0] <= t < fde[1]) or t not in ins:
            break
        out.append(t)
    if not out:
        raise ValueError(f'empty jump table {table:#x} at {a:#x}')
    return table, out


def cfg(img, fde, ins=None):
    """Instruction-level successor map of one FDE (direct edges, resolved jump tables; calls fall through)."""
    ins = ins or img.insns(fde)
    order = sorted(ins)
    succ = {}
    for a, i in ins.items():
        nxt = a + i.size
        m = i.mnemonic
        if m in ('ret', 'ud2', 'hlt', 'int3'):
            succ[a] = []
        elif m == 'jmp':
            op = i.operands[0]
            if op.type == x86.X86_OP_IMM:
                succ[a] = [op.imm]
            elif op.type == x86.X86_OP_REG:
                succ[a] = jump_table(img, fde, ins, order, a)[1]
            else:
                raise ValueError(f'unresolved indirect jump at {a:#x}')
        elif m.startswith('j'):
            succ[a] = [i.operands[0].imm, nxt]
        else:
            succ[a] = [nxt]
    return ins, succ


def cannot_return(img, target, cache):
    """True when `target` is a function start whose FDE holds no `ret`, no indirect jump and no jump
    that leaves the FDE: such a callee cannot return to its caller."""
    if target in cache:
        return cache[target]
    fde = img.fde_of(target)
    ok = False
    if fde is not None and fde[0] == target:
        ok = True
        for i in img.dis(*fde):
            if i.mnemonic == 'ret':
                ok = False
            elif i.mnemonic.startswith('j'):
                op = i.operands[0]
                if op.type != x86.X86_OP_IMM or not (fde[0] <= op.imm < fde[1]):
                    ok = False
            if not ok:
                break
    cache[target] = ok
    return ok


def call_target(img, i):
    op = i.operands[0]
    if op.type == x86.X86_OP_IMM:
        return op.imm
    slot = img.ript(i)
    return img.rel.get(slot) if slot is not None else None


def cut_noreturn(img, ins, succ):
    """Drop the fall-through edge of every call whose resolved callee cannot return."""
    cache, cut = {}, []
    for a, i in ins.items():
        if i.mnemonic == 'call':
            t = call_target(img, i)
            if t is not None and cannot_return(img, t, cache):
                succ[a] = []
                cut.append(a)
    return cut


def reach(succ, roots, cut_edges=(), cut_nodes=()):
    seen, todo = set(), [r for r in roots if r not in cut_nodes]
    cut_edges = set(cut_edges)
    while todo:
        a = todo.pop()
        if a in seen or a not in succ:
            continue
        seen.add(a)
        for b in succ[a]:
            if (a, b) not in cut_edges and b not in cut_nodes and b not in seen:
                todo.append(b)
    return seen


RESULTS = []


def check(name, cond, detail=''):
    RESULTS.append((name, bool(cond), detail))


def norm(i):
    return f'{i.mnemonic} {i.op_str}' if i is not None else 'missing'


def at(ins, va, text):
    i = ins.get(va)
    return i is not None and norm(i) == text


def writes_reg(i, regs):
    _, written = i.regs_access()
    return any(r in regs for r in written)


RBX = {x86.X86_REG_RBX, x86.X86_REG_EBX, x86.X86_REG_BX, x86.X86_REG_BL, x86.X86_REG_BH}
R14 = {x86.X86_REG_R14, x86.X86_REG_R14D, x86.X86_REG_R14W, x86.X86_REG_R14B}
TEMPLATE = b'\x0einvalid type: \xc0\x0b, expected \xc0\x00'


def check_invalid_type_builder(img, tag, start, end, expected_vt, post_call):
    """A straight-line invalid_type(Unexpected::Unsigned(sil), &Expected) builder that calls 0x3046740."""
    fde = img.fde_of(start)
    check(f'{tag}.fde', fde == (start, end), str(fde))
    ins = img.insns(fde)
    branches = [a for a, i in ins.items() if i.mnemonic.startswith('j')]
    calls = [i for i in ins.values() if i.mnemonic == 'call']
    check(f'{tag}.straight_line', not branches and len(calls) == 1
          and calls[0].operands[0].type == x86.X86_OP_IMM and calls[0].operands[0].imm == 0x3046740,
          f'branches={branches} calls={[norm(c) for c in calls]}')
    body = list(ins.values())
    check(f'{tag}.rbx_is_out', norm(body[2]) == 'mov rbx, rdi' and
          not any(writes_reg(i, RBX) for i in body[3:] if i.mnemonic not in ('pop',)), norm(body[2]))
    check(f'{tag}.unexpected_unsigned',
          any(norm(i) == 'movzx eax, sil' for i in body) and any(norm(i) == 'mov byte ptr [rsp + 0x38], 1' for i in body)
          and any(norm(i) == 'mov qword ptr [rsp + 0x40], rax' for i in body))
    vt = [img.ript(i) for i in body if i.mnemonic == 'lea' and img.ript(i) == expected_vt]
    check(f'{tag}.expected_vtable', len(vt) == 1, hex(expected_vt))
    tmpl = [i for i in body if i.mnemonic == 'lea' and img.ript(i) == 0x44f07a and i.op_str.startswith('rsi')]
    check(f'{tag}.template', len(tmpl) == 1 and img.cstr(0x44f07a, len(TEMPLATE)) == TEMPLATE)
    after = [norm(i) for i in body if i.address > calls[0].address]
    check(f'{tag}.after_call', after == post_call, str(after))


def locus_checks(img):
    # --- the error constructor 0x3046740: every returning path stores tag 6 at [rdi] ---
    efde = img.fde_of(0x3046740)
    check('err6.fde', efde == (0x3046740, 0x30467da), str(efde))
    eins, esucc = cfg(img, efde)
    check('err6.store', at(eins, 0x30467bd, 'mov byte ptr [rbx], 6'))
    check('err6.rbx', at(eins, 0x304674e, 'mov rbx, rdi')
          and [a for a, i in eins.items() if writes_reg(i, RBX)] == [0x304674e, 0x30467c4])
    rets = [a for a, i in eins.items() if i.mnemonic == 'ret']
    no6 = reach(esucc, [efde[0]], cut_nodes={0x30467bd})
    check('err6.every_ret_after_store', rets == [0x30467cb] and 0x30467cb in reach(esucc, [efde[0]])
          and not (set(rets) & no6), f'rets={[hex(r) for r in rets]}')
    tail = eins[max(eins)]
    check('err6.other_exit_noreturn', norm(tail).startswith('call qword ptr [rip') and img.ript(tail) == 0x64df498
          and tail.address + tail.size == efde[1], norm(tail))

    # --- element decoders of the byte-payload visitor ---
    check_invalid_type_builder(img, 'elem0.0x421da60', 0x421da60, 0x421dadd, 0x64834f8,
                               ['mov qword ptr [rbx], 2', 'mov rax, rbx', 'add rsp, 0x50', 'pop rbx', 'ret '])
    check_invalid_type_builder(img, 'chn.0x467f840', 0x467f840, 0x467f8b2, 0x6491330,
                               ['mov rax, rbx', 'add rsp, 0x50', 'pop rbx', 'ret '])
    check('chn.decoder.vt18', img.q(0x6491330 + 0x18) == 0x46ddb50)
    xins = img.insns(img.fde_of(0x46ddb50))
    el, ed = xins.get(0x46ddb5b), xins.get(0x46ddb62)
    check('chn.expected.text', el is not None and img.ript(el) == 0x482104 and ed is not None
          and ed.operands[1].imm == 0xa and img.cstr(0x482104, 10) == b'enum Chain')

    # --- the byte-payload Locus visitor 0x2fc21d0 ---
    fde = img.fde_of(0x2fc21d0)
    check('locus_seq.fde', fde == (0x2fc21d0, 0x2fc35b6), str(fde))
    ins, succ = cfg(img, fde)
    rec = ins.get(0x2fc2201)
    check('locus_seq.record', rec is not None and img.ript(rec) == 0x6464530 and img.q(0x6464530) == 0x794eba
          and img.q(0x6464538) == 29 and img.cstr(0x794eba, 29) == b'struct Locus with 16 elements')
    check('locus_seq.empty_exit', at(ins, 0x2fc21f9, 'je 0x2fc2201') and at(ins, 0x2fc21ff, 'jne 0x2fc2230')
          and at(ins, 0x2fc2217, 'xor esi, esi') and at(ins, 0x2fc2219, 'call 0x2f7fe90'))
    check('locus_seq.elem0', at(ins, 0x2fc2248, 'movzx eax, byte ptr [rax]') and at(ins, 0x2fc225c, 'call 0x421da60')
          and at(ins, 0x2fc2289, 'cmp r13, 2') and at(ins, 0x2fc228d, 'jne 0x2fc22d0')
          and at(ins, 0x2fc22b7, 'mov qword ptr [rbx], 2'))
    check('locus_seq.elem5', at(ins, 0x2fc2869, 'movzx esi, byte ptr [rax]') and at(ins, 0x2fc2878, 'call 0x467f840')
          and at(ins, 0x2fc287d, 'movzx eax, byte ptr [rsp + 0x330]') and at(ins, 0x2fc2891, 'cmp al, 9')
          and at(ins, 0x2fc2893, 'jne 0x2fc2980'))
    il = img.dis(0x2fc2939, 0x2fc2959)
    check('locus_seq.elem5.index', any(norm(i) == 'mov esi, 5' for i in il)
          and any(norm(i) == 'call 0x2f7fe90' for i in il))
    check('locus_seq.store_b9a', at(ins, 0x2fc32ad, 'mov byte ptr [rbx + 0xb9a], al')
          and at(ins, 0x2fc32a8, 'movzx eax, byte ptr [rsp + 7]') and at(ins, 0x2fc288d, 'mov byte ptr [rsp + 7], cl'))
    roots = [fde[0]] + img.landing_pads(fde)
    final = [a for a in ins if 0x2fc302f <= a <= 0x2fc32b3]
    full = reach(succ, roots)
    no0 = reach(succ, roots, cut_edges={(0x2fc228d, 0x2fc22d0)})
    no5 = reach(succ, roots, cut_edges={(0x2fc2893, 0x2fc2899)})
    check('locus_seq.final_reachable', 0x2fc32ad in full and final and all(a in full for a in final),
          f'{len(final)} final-assembly instructions, {len(roots) - 1} landing pads')
    check('locus_seq.final_needs_elem0_success', not any(a in no0 for a in final))
    check('locus_seq.final_needs_elem5_success', not any(a in no5 for a in final))
    calls, relocs = img.call_census(0x2fc21d0)
    check('locus_seq.only_caller', calls == [0x332dd91] and relocs == [], f'{[hex(c) for c in calls]} {relocs}')

    # --- the live MessagePack Locus decoder 0x332c430 ---
    mfde = img.fde_of(0x332c430)
    check('locus_map.fde', mfde == (0x332c430, 0x333208d), str(mfde))
    mins, msucc = cfg(img, mfde)
    check('locus_map.bin16_block',
          at(mins, 0x332dd35, 'movzx eax, word ptr [rsi]') and at(mins, 0x332dd38, 'rol ax, 8')
          and at(mins, 0x332dd4d, 'sub rcx, rax') and at(mins, 0x332dd50, 'jb 0x332ddd7')
          and at(mins, 0x332dd56, 'lea rdi, [rsi + rax]')
          and at(mins, 0x332dd6a, 'mov qword ptr [rsp + 0x1c70], rsi')
          and at(mins, 0x332dd72, 'mov qword ptr [rsp + 0x1c78], rdi')
          and at(mins, 0x332dd7a, 'mov qword ptr [rsp + 0x1c80], 0')
          and at(mins, 0x332dd86, 'lea rsi, [rsp + 0x1c70]') and at(mins, 0x332dd8e, 'mov rdi, rbx')
          and at(mins, 0x332dd91, 'call 0x2fc21d0'))
    check('locus_map.chn_map_arm',
          at(mins, 0x332d17f, 'cmp byte ptr [rsp + 0xf], 4') and at(mins, 0x332d195, 'call 0x2f35c20')
          and at(mins, 0x332d1a2, 'movzx ecx, byte ptr [rsp + 0xc71]') and at(mins, 0x332d1aa, 'mov byte ptr [rsp + 0xf], cl')
          and at(mins, 0x3330c39, 'movzx eax, byte ptr [rsp + 0xf]') and at(mins, 0x3330c3e, 'mov byte ptr [rsp + 0x280a], al'))
    check('locus_map.chn_array_elem5',
          at(mins, 0x332f373, 'call 0x2f35c20') and at(mins, 0x332f380, 'movzx r14d, byte ptr [rsp + 0x601]')
          and at(mins, 0x332f389, 'cmp al, 9') and at(mins, 0x332f391, 'cmp r14b, 4') and at(mins, 0x332f395, 'je 0x332f30c')
          and at(mins, 0x332f322, 'mov esi, 5') and at(mins, 0x332f327, 'call 0x2f7fe90')
          and at(mins, 0x3331687, 'mov byte ptr [rsp + 0x280a], r14b'))
    # r14 reaching definition: 0x332f380 dominates 0x3331687 once calls into bodies that cannot return
    # lose their fall-through edge, and no instruction on a path between the two writes r14
    mroots = [mfde[0]] + img.landing_pads(mfde)
    nsucc = dict(msucc)
    cut = cut_noreturn(img, mins, nsucc)
    dom = 0x3331687 not in reach(nsucc, mroots, cut_nodes={0x332f380}) and 0x3331687 in reach(nsucc, mroots)
    check('locus_map.noreturn_calls', len(cut) > 0, f'{len(cut)} calls into bodies without ret')
    msucc = nsucc
    fwd = reach(msucc, [0x332f380])
    pred = {}
    for a, bs in msucc.items():
        for b in bs:
            pred.setdefault(b, []).append(a)
    back, todo = set(), [0x3331687]
    while todo:
        a = todo.pop()
        if a in back:
            continue
        back.add(a)
        todo.extend(p for p in pred.get(a, []) if p != 0x332f380)
    between = (fwd & back) - {0x332f380, 0x3331687}
    clob = sorted(a for a in between if writes_reg(mins[a], R14))
    check('locus_map.chn_array_r14_flow', dom and not clob, f'{len(between)} insns between, r14 writers {clob[:4]}')
    check('locus_map.b9a_offset', 0x280a - 0x1c70 == 0xb9a)
    check('locus_map.copy_array', at(mins, 0x33316f6, 'lea rdi, [rsp + 0xc70]') and at(mins, 0x33316fe, 'lea rsi, [rsp + 0x1c70]')
          and at(mins, 0x3331706, 'mov edx, 0xba0') and mins.get(0x333170b) is not None
          and img.ript(mins[0x333170b]) == 0x64df508 and at(mins, 0x3331727, 'lea rsi, [rsp + 0xc70]')
          and at(mins, 0x333172f, 'jmp 0x332e022'))
    check('locus_map.copy_out', at(mins, 0x332e01a, 'lea rsi, [rsp + 0x1c70]') and at(mins, 0x332e022, 'mov edx, 0xba0')
          and at(mins, 0x332e027, 'mov rdi, rbx') and mins.get(0x332e02a) is not None
          and img.ript(mins[0x332e02a]) == 0x64df508)
    check('locus_map.memcpy_slot', img.glob.get(0x64df508) == 'memcpy', img.glob.get(0x64df508))


WINDOW = (0x64fdbb0, 0x64fdbd0)   # gated set {0x64fdbb0, 0x64fdbb8, 0x64fdbc0} and its Once state 0x64fdbc8
TWINS = {
    # entry dispatch byte +0x71 through a rel32 table; state-0 arm copies +0x70 -> +0x72
    0x2aeaef0: dict(end=0x2af0654, table=0x6041ec, cmp=0x2aeb90a),
    0x2cb6500: dict(end=0x2cbbbdf, table=0x60bb44, cmp=0x2cb6f2a),
}


def rip_census(img, lo, hi):
    """Binary-wide census of RIP-relative operands that resolve into [lo, hi), plus RELATIVE relocations
    whose addend falls there. Candidate disp32 fields follow a mod=00/rm=101 ModRM byte; each one must be
    confirmed by decoding its FDE, and a candidate position that no decoded instruction confirms is
    reported rather than dropped."""
    t = img.sec('.text')
    tb = img.data[t['offset']:t['offset'] + t['size']]
    cand = {}
    for m in re.finditer(rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', tb):
        p = m.end()
        if p + 4 > len(tb):
            break
        nxt = t['address'] + p + 4 + struct.unpack_from('<i', tb, p)[0]
        for adj in (0, 1, 2, 4):
            if lo <= nxt + adj < hi:
                cand.setdefault(t['address'] + p, set()).add(nxt + adj)
    refs, unconfirmed, cache = {}, [], {}
    for dva, targets in sorted(cand.items()):
        fde = img.fde_of(dva)
        hit = None
        if fde is not None:
            if fde not in cache:
                cache[fde] = img.dis(*fde)
            for i in cache[fde]:
                if i.address < dva < i.address + i.size and img.ript(i) in targets:
                    hit = i
                    break
        if hit is None:
            unconfirmed.append(dva)
        else:
            refs[hit.address] = (img.ript(hit), norm(hit), fde)
    relocs = sorted(o for o, a in img.rel.items() if lo <= a < hi)
    return refs, unconfirmed, relocs


def gate_layout(img, start, a, ins, refs):
    """Derive the gated block G (fall-through of the jne after the cmp up to the end of the last set load)
    and the cold Once block K (target of the Once-state jne inside G up to its jump back into G)."""
    C = a['cmp']
    J = C + ins[C].size
    F = J + ins[J].size
    loads = sorted(r for r, (tgt, _, _) in refs.items() if F <= r < F + 0x100)
    G = (F, loads[-1] + ins[loads[-1]].size) if loads else (F, F)
    once = [r for r in loads if refs[r][0] == 0x64fdbc8]
    K = None
    if once:
        k = sorted(ins).index(once[0])
        test, jcc = [ins[x] for x in sorted(ins)[k + 1:k + 3]]
        if norm(test) == 'test eax, eax' and jcc.mnemonic == 'jne':
            ks = jcc.operands[0].imm
            ke = next((x + ins[x].size for x in sorted(ins) if x >= ks and ins[x].mnemonic == 'jmp'), None)
            K = (ks, ke)
    return C, J, F, G, K, loads


def gate_checks(img, census=None):
    census = census or rip_census(img, *WINDOW)
    refs, unconfirmed, relocs = census
    blocks = []
    for start, a in TWINS.items():
        tag = hex(start)
        fde = img.fde_of(start)
        check(f'gate.{tag}.fde', fde == (start, a['end']), str(fde))
        ins, succ = cfg(img, fde)
        order = sorted(ins)
        # state 0 of the entry dispatch is the arm that copies +0x70 -> +0x72
        disp = [x for x in order[:40] if norm(ins[x]) == 'movzx eax, byte ptr [rdi + 0x71]']
        jt = [x for x in order[:48] if ins[x].mnemonic == 'jmp' and ins[x].operands[0].type == x86.X86_OP_REG]
        table, targets = jump_table(img, fde, ins, order, jt[0]) if jt else (None, [])
        arm = targets[0] if targets else None
        nxt = order[order.index(arm) + 1] if arm in ins else None
        check(f'gate.{tag}.state0_copy',
              len(disp) == 1 and table == a['table'] and any(norm(ins[x]) == 'mov rbx, rdi' for x in order[:disp[0]] if disp)
              and at(ins, arm, 'movzx eax, byte ptr [rbx + 0x70]') and at(ins, nxt, 'mov byte ptr [rbx + 0x72], al'),
              f'table {table and hex(table)} entry0 {arm and hex(arm)}')
        C, J, F, G, K, loads = gate_layout(img, start, a, ins, refs)
        raw = img.data[img.off(C):img.off(C) + 4]
        check(f'gate.{tag}.cmp3', raw == bytes.fromhex('807b7203') and at(ins, C, 'cmp byte ptr [rbx + 0x72], 3'),
              raw.hex())
        j = ins.get(J)
        T = j.operands[0].imm if j is not None and j.mnemonic.startswith('j') and j.operands[0].type == x86.X86_OP_IMM else None
        inside = lambda v: G[0] <= v < G[1] or (K is not None and K[0] <= v < K[1])  # noqa: E731
        check(f'gate.{tag}.polarity',
              j is not None and img.data[img.off(J):img.off(J) + 2] == b'\x0f\x85' and j.mnemonic == 'jne'
              and F == J + 6 and T is not None and not inside(T),
              f'{norm(j)}; fall-through {F:#x} reads the set, taken edge skips it')
        loaded = sorted(refs[r][0] for r in loads)
        check(f'gate.{tag}.set_loads_in_G',
              loaded == [0x64fdbb0, 0x64fdbb8, 0x64fdbc0, 0x64fdbc8] and all(G[0] <= r < G[1] for r in loads),
              f'G=[{G[0]:#x},{G[1]:#x}) loads {[hex(x) for x in loaded]}')
        kref = sorted((refs[r][0], refs[r][1].split()[0]) for r in refs if K and K[0] <= r < K[1])
        kj = ins.get(K[1] - 5) if K else None
        check(f'gate.{tag}.cold_once_block',
              K is not None and kref == [(0x64fdbb0, 'lea'), (0x64fdbc8, 'lea')] and kj is not None
              and kj.mnemonic == 'jmp' and G[0] <= kj.operands[0].imm < G[1]
              and any(img.ript(ins[x]) == 0x64df9f0 for x in ins if K[0] <= x < K[1])
              and ins[order[order.index(K[0]) - 1]].mnemonic in ('jmp', 'ret', 'ud2'),
              f'K=[{K[0]:#x},{K[1]:#x})' if K else 'missing')
        roots = [fde[0]] + img.landing_pads(fde)
        entries = sorted({(u, v) for u, vs in succ.items() for v in vs if inside(v) and not inside(u)})
        check(f'gate.{tag}.sole_entry',
              entries == [(J, F)] and not any(inside(r) for r in roots),
              f'{[(hex(u), hex(v)) for u, v in entries]}; {len(roots) - 1} landing pads')
        blocks.append((fde, G, K))
    in_blocks = lambda r: any(G[0] <= r < G[1] or (K and K[0] <= r < K[1]) for _, G, K in blocks)  # noqa: E731
    stray = sorted(hex(r) for r in refs if not in_blocks(r))
    check('census.window', len(refs) == 12 and not stray and not unconfirmed and not relocs,
          f'{len(refs)} RIP refs into [{WINDOW[0]:#x},{WINDOW[1]:#x}); outside G/K {stray}; '
          f'unconfirmed {[hex(u) for u in unconfirmed]}; relocs {relocs}')


RAX = {x86.X86_REG_RAX, x86.X86_REG_EAX, x86.X86_REG_AX, x86.X86_REG_AL, x86.X86_REG_AH}
RBP = {x86.X86_REG_RBP, x86.X86_REG_EBP, x86.X86_REG_BP, x86.X86_REG_BPL}
SHAPERS = {
    # shaper body: (self register, gate body, record source)
    0x2ae41e0: ('rbx', 0x2aeaef0),
    0x2cde430: ('r13', 0x2cb6500),
}


def straight(ins, succ, lo, hi):
    """True when [lo, hi] is one straight-line run: no branch before hi and no edge entering (lo, hi]."""
    run = [a for a in sorted(ins) if lo <= a <= hi]
    if any(ins[a].mnemonic.startswith('j') or ins[a].mnemonic == 'ret' for a in run[:-1]):
        return False
    inside = set(run[1:])
    return not any(v in inside and u not in run for u, vs in succ.items() for v in vs)


def writer_checks(img):
    """The writer chain of the gate byte (established by RE-005-node115-config-fetch and
    RE-005-node115-key-consumers; re-derived here): the `chain` CLI value -> 0x564cce0 record +0x90
    -> shaper phase +0xa0 -> +0x1e8 -> +0x290 (= gate future +0x70) -> gate +0x72."""
    check('writer.slots', img.rel.get(0x64e73c8) == 0x564cce0 and img.rel.get(0x64e73c0) == 0x564d700
          and img.rel.get(0x64e1d08) == 0x163a4b0 and img.rel.get(0x64e1da8) == 0x165de90)
    fde = img.fde_of(0x564cce0)
    check('writer.lookup_d.fde', fde == (0x564cce0, 0x564cf36), str(fde))
    li, ls = cfg(img, fde)
    k = li.get(0x564ccf7)
    check('writer.lookup_d.chain_value', at(li, 0x564ccf4, 'mov rbx, rdi') and k is not None
          and img.ript(k) == 0x92a7be and img.cstr(0x92a7be, 5) == b'chain' and at(li, 0x564ccfe, 'mov edx, 5')
          and at(li, 0x564cd06, 'call 0x4e4ca30') and at(li, 0x564cd0e, 'je 0x564cee3'))
    w = lambda v: struct.pack('<I', v)  # noqa: E731
    names = {
        'Local': (w(0x61636f4c) + b'l', [(0x564cd1a, 'cmp rdx, 5'), (0x564cd20, 'mov ecx, 0x61636f4c'),
                                          (0x564cd2b, 'xor eax, 0x6c'), (0x564cd30, 'jne 0x564cd72'),
                                          (0x564cd32, 'xor ebp, ebp'), (0x564cd34, 'jmp 0x564cd9f')], 0),
        'Sandbox': (w(0x646e6153)[:3] + w(0x786f6264), [(0x564cd14, 'cmp rdx, 7'), (0x564cd36, 'mov ecx, 0x646e6153'),
                                                       (0x564cd3d, 'mov edx, 0x786f6264'), (0x564cd47, 'je 0x564cd97'),
                                                       (0x564cd97, 'mov bpl, 1')], 1),
        'Testnet': (w(0x74736554)[:3] + w(0x74656e74), [(0x564cd49, 'mov ecx, 0x74736554'), (0x564cd50, 'mov edx, 0x74656e74'),
                                                       (0x564cd5a, 'je 0x564cd9c'), (0x564cd9c, 'mov bpl, 2')], 2),
        'Mainnet': (w(0x6e69614d)[:3] + w(0x74656e6e), [(0x564cd5c, 'mov ecx, 0x6e69614d'), (0x564cd63, 'mov edx, 0x74656e6e'),
                                                       (0x564cd6b, 'mov bpl, 3'), (0x564cd70, 'je 0x564cd9f')], 3),
    }
    for name, (text, pins, tag) in names.items():
        check(f'writer.lookup_d.name.{name}', text == name.encode() and all(at(li, a, t) for a, t in pins), f'tag {tag}')
    u = li.get(0x564cd91)
    check('writer.lookup_d.other_name_panics', at(li, 0x564cd72, 'lea rdi, [rip - 0x4d22647]') and at(li, 0x564cd8c, 'mov esi, 0x2b')
          and img.cstr(0x92a732, 0x2b) == b'called `Result::unwrap()` on an `Err` value' and u is not None
          and img.ript(u) == 0x64df6a0 and img.rel.get(0x64df6a0) == 0x1680c30 and cannot_return(img, 0x1680c30, {}))
    check('writer.lookup_d.store_90', at(li, 0x564ceb5, 'mov byte ptr [rbx + 0x90], bpl'))
    ns = dict(ls)
    cut_noreturn(img, li, ns)
    fwd = reach(ns, [0x564cd9f])
    pred = {}
    for a, bs in ns.items():
        for b in bs:
            pred.setdefault(b, []).append(a)
    back, todo = set(), [0x564ceb5]
    while todo:
        a = todo.pop()
        if a not in back:
            back.add(a)
            todo.extend(pred.get(a, []))
    between = (fwd & back) - {0x564ceb5}
    roots = [fde[0]] + img.landing_pads(fde)
    check('writer.lookup_d.bpl_flow', 0x564ceb5 not in reach(ns, roots, cut_nodes={0x564cd9f})
          and not any(writes_reg(li[a], RBP) for a in between), f'{len(between)} insns from the join to the store')
    # builder_c: record from the slot call copied out whole
    bi = img.insns(img.fde_of(0x2b7b640))
    bcall = bi.get(0x2b7b73f)
    check('writer.builder_c', at(bi, 0x2b7b64c, 'mov rbx, rdi') and at(bi, 0x2b7b732, 'lea rdi, [rsp + 0x2a0]')
          and bcall is not None and img.ript(bcall) == 0x64e73c8 and at(bi, 0x2b7b74d, 'lea rsi, [rsp + 0x2a0]')
          and at(bi, 0x2b7b755, 'mov edx, 0x98') and at(bi, 0x2b7b75a, 'mov rdi, rbx')
          and bi.get(0x2b7b75d) is not None and img.ript(bi[0x2b7b75d]) == 0x64df508)
    # shapers: record +0x90 -> phase +0xa0 -> +0x1e8 -> +0x290 -> gate(rdi = phase + 0x220)
    sa = img.insns(img.fde_of(0x2ae41e0))
    check('writer.shaper_a.record', at(sa, 0x2ae4367, 'lea rdi, [rsp + 0xd0]') and img.ript(sa[0x2ae437a]) == 0x64e73c8
          and at(sa, 0x2ae4422, 'mov rax, qword ptr [rsp + 0x160]') and at(sa, 0x2ae442a, 'mov qword ptr [rsp + 0x620], rax')
          and at(sa, 0x2ae4443, 'mov qword ptr [rbx + 0x10], rcx') and at(sa, 0x2ae4477, 'mov rcx, qword ptr [rsp + 0x620]')
          and at(sa, 0x2ae447f, 'mov qword ptr [rbx + 0xa0], rcx'))
    sc = img.insns(img.fde_of(0x2cde430))
    check('writer.shaper_c.record', at(sc, 0x2cde52b, 'lea rdi, [rsp + 0x410]') and at(sc, 0x2cde533, 'call 0x2b7b640')
          and at(sc, 0x2cde54d, 'lea rdi, [r13 + 0x10]') and at(sc, 0x2cde551, 'lea rsi, [rsp + 0x410]')
          and at(sc, 0x2cde559, 'mov edx, 0x98') and img.ript(sc[0x2cde55e]) == 0x64df508)
    tagload = {0x2ae41e0: (0x2ae44c8, 0x2ae44ce), 0x2cde430: (0x2cde564, 0x2cde56b)}
    for body, (reg, gate) in SHAPERS.items():
        tag = hex(body)
        fde = img.fde_of(body)
        si, ss = cfg(img, fde)
        ld, st = tagload[body]
        check(f'writer.{tag}.tag_byte', at(si, ld, f'mov edi, dword ptr [{reg} + 0xa0]')
              and at(si, st, f'mov byte ptr [{reg} + 0x1e8], dil'))
        stores = {}
        for a, i in si.items():
            if i.mnemonic.startswith('mov') and i.operands and i.operands[0].type == x86.X86_OP_MEM \
                    and i.operands[0].mem.base != x86.X86_REG_RSP and i.operands[0].mem.disp in (0xa0, 0x1e8, 0x290):
                stores.setdefault(i.operands[0].mem.disp, []).append(a)
        calls, relocs = img.call_census(gate)
        sites_ok = len(calls) == 2 and not relocs and all(fde[0] <= c < fde[1] for c in calls)
        order = sorted(si)
        dispatch = next(x for x in order if si[x].mnemonic == 'jmp' and si[x].operands[0].type == x86.X86_OP_REG)
        resumes = []
        for c in calls:
            seq = sorted(x for x in si if x <= c)[-40:]
            mz = [x for x in seq if norm(si[x]) == f'movzx eax, byte ptr [{reg} + 0x1e8]']
            sv = [x for x in seq if norm(si[x]) == f'mov byte ptr [{reg} + 0x290], al']
            if not mz or not sv:
                sites_ok = False
                continue
            mid = [x for x in seq if mz[-1] < x < sv[-1]]
            lea = [x for x in seq if sv[-1] < x < c and si[x].mnemonic == 'lea' and norm(si[x]).endswith(f', [{reg} + 0x220]')]
            # the store segment is straight-line; the only other way to the call is the shaper's own
            # state dispatch resuming at the `lea` (a re-poll of the gate future already initialised)
            tail = [x for x in order if sv[-1] < x <= c]
            ent = sorted({(u, v) for u, vs in ss.items() for v in vs if v in tail and u not in tail and u != sv[-1]})
            resumes += [f'{u:#x}->{v:#x}' for u, v in ent]
            sites_ok &= (straight(si, ss, mz[-1], sv[-1]) and not any(writes_reg(si[x], RAX) for x in mid)
                         and any(norm(si[x]) == f'mov byte ptr [{reg} + 0x291], 0' for x in tail)
                         and len(lea) == 1 and all(u == dispatch and v == lea[0] for u, v in ent)
                         and not any(si[x].mnemonic.startswith('j') for x in tail[:-1]))
        check(f'writer.{tag}.gate_calls', sites_ok,
              f'{[hex(c) for c in calls]} -> {gate:#x}; state-dispatch resumes {resumes}')
        expected = {0xa0: [], 0x1e8: [st], 0x290: sorted(x for x in stores.get(0x290, []))}
        if body == 0x2ae41e0:
            expected[0xa0] = [0x2ae447f]
        check(f'writer.{tag}.only_writers', stores.get(0x1e8) == [st] and stores.get(0xa0, []) == expected[0xa0]
              and len(stores.get(0x290, [])) == 2,
              ' '.join(f'+{d:#x}:{[hex(x) for x in v]}' for d, v in sorted(stores.items())))
    gi = img.insns(img.fde_of(0x2aeaef0))
    check('gate.key_splice', at(gi, 0x2aeb170, 'movzx r15d, byte ptr [rbx + 0x72]') and at(gi, 0x2aeb179, 'mov ecx, r15d')
          and at(gi, 0x2aeb17c, 'shl ecx, 0x18') and at(gi, 0x2aeb17f, 'inc ecx'))
    ji = img.insns(img.fde_of(0x56467d0))
    check('startup.cmp_b9a', img.fde_of(0x56467d0) == (0x56467d0, 0x56471a8)
          and at(ji, 0x5646ba8, 'cmp byte ptr [rax + 0xb9a], r15b'))


def gate_records(img):
    """Binary-derived gate records (consumed by src/l1-shared/tests/chain_selectors.rs)."""
    refs, unconfirmed, relocs = rip_census(img, *WINDOW)
    rows = []
    for start, a in TWINS.items():
        fde = img.fde_of(start)
        ins, _ = cfg(img, fde)
        order = sorted(ins)
        jt = [x for x in order[:48] if ins[x].mnemonic == 'jmp' and ins[x].operands[0].type == x86.X86_OP_REG]
        table, targets = jump_table(img, fde, ins, order, jt[0])
        arm = targets[0]
        C, J, F, G, K, loads = gate_layout(img, start, a, ins, refs)
        c, j = ins[C], ins[J]
        rows.append({
            'body': hex(start),
            'branch': j.mnemonic,
            'branch_at': hex(J),
            'branch_bytes': img.data[img.off(J):img.off(J) + j.size].hex(),
            'branch_target': hex(j.operands[0].imm),
            'cmp_at': hex(C),
            'cmp_bytes': img.data[img.off(C):img.off(C) + c.size].hex(),
            'cmp_imm': c.operands[1].imm,
            'cmp_operand': f'byte [rbx+{c.operands[0].mem.disp:#x}]',
            'cold_block': [hex(K[0]), hex(K[1])],
            'copy_at': [hex(arm), hex(order[order.index(arm) + 1])],
            'fde_end': hex(fde[1]),
            'gated_block': [hex(G[0]), hex(G[1])],
            'landing_pads': len(img.landing_pads(fde)),
            'set_loads': [[hex(r), hex(refs[r][0])] for r in loads],
            'set_read_when': {'jne': 'equal', 'je': 'not_equal'}.get(j.mnemonic, 'unknown'),
            'state0_arm': hex(arm),
            'state_table': hex(table),
        })
    return {
        'artifact_sha256': SHA,
        'census': {'relocations': [hex(r) for r in relocs], 'rip_refs': [hex(r) for r in sorted(refs)],
                   'unconfirmed': [hex(u) for u in unconfirmed], 'window': [hex(WINDOW[0]), hex(WINDOW[1])]},
        'gates': rows,
        'packet': 'RE-015-node115-locus-chain-field-and-gate',
    }


def records_text(img):
    return json.dumps(gate_records(img), indent=1, sort_keys=True) + '\n'


def run_checks(img):
    RESULTS.clear()
    locus_checks(img)
    gate_checks(img)
    writer_checks(img)
    return list(RESULTS)


def mutate(img, patches):
    d = bytearray(img.data)
    for va, b in patches:
        o = img.off(va)
        d[o:o + len(b)] = b
    return Image(bytes(d), base=img)


def controls(img):
    """Negative controls: each mutated in-memory copy must fail the named check."""
    ga = TWINS[0x2aeaef0]
    C, J = ga['cmp'], ga['cmp'] + 4
    fde = img.fde_of(0x2aeaef0)
    ins = img.insns(fde)
    refs = rip_census(img, *WINDOW)[0]
    _, _, F, G, K, _ = gate_layout(img, 0x2aeaef0, ga, ins, refs)
    # an e9 jmp after K and outside G/K, redirected into the middle of G
    far = next(x for x in sorted(ins) if x >= K[1] and img.data[img.off(x)] == 0xe9)
    inject = 0x2aeb936
    e3 = struct.unpack_from('<i', img.data, img.off(ga['table']) + 12)[0]
    extra = 0x467f876  # mov rax, qword ptr [rip + d] (7 bytes) in an unrelated FDE
    return [
        ('M1 nop the jne after the gate cmp', [(J, b'\x90' * 6)], 'gate.0x2aeaef0.polarity'),
        ('M2 gate immediate 3 -> 2', [(C + 3, b'\x02')], 'gate.0x2aeaef0.cmp3'),
        ('M3 state-0 table entry -> state-3 arm', [(ga['table'], struct.pack('<i', e3))], 'gate.0x2aeaef0.state0_copy'),
        ('M4 invert the gate jcc (jne -> je)', [(J + 1, b'\x84')], 'gate.0x2aeaef0.polarity'),
        ('M5 add a set reader in 0x467f840', [(extra + 3, struct.pack('<i', WINDOW[0] - (extra + 7)))], 'census.window'),
        (f'M6 redirect jmp {far:#x} into G', [(far + 1, struct.pack('<i', inject - (far + 5)))], 'gate.0x2aeaef0.sole_entry'),
        ('M7 bypass to the Locus final assembly', [(0x2fc2219, b'\xe9' + struct.pack('<i', 0x2fc302f - 0x2fc221e))],
         'locus_seq.final_needs_elem0_success'),
        ('M8 add a second +0x290 writer in 0x2ae41e0', [(0x2ae5469, bytes.fromhex('c68390020000') + b'\x01')],
         'writer.0x2ae41e0.only_writers'),
    ]


def main():
    img = Image(load())
    if sys.argv[1:] == ['--write']:
        RECORDS.write_text(records_text(img))
        print(f'wrote {RECORDS.name}')
        return
    results = run_checks(img)
    committed = RECORDS.read_text() if RECORDS.exists() else ''
    results.append(('records.json.matches', committed == records_text(img), 'regenerate with --write'))
    ok = all(c for _, c, _ in results)
    for name, c, detail in results:
        print(f'{"PASS" if c else "FAIL"}  {name}  {detail}')
    print(f'\n{sum(c for _, c, _ in results)}/{len(results)} checks passed on the authenticated image')
    caught = 0
    cases = controls(img)
    for label, patches, expect in cases:
        try:
            failing = {n for n, c, _ in run_checks(mutate(img, patches)) if not c}
        except Exception as exc:  # a mutation that breaks decoding is also a detected failure
            failing = {expect}
            label += f' (raised {type(exc).__name__})'
        hit = expect in failing
        caught += hit
        print(f'{"CAUGHT" if hit else "MISSED"}  {label}: expected {expect} to fail; failing {sorted(failing)}')
    print(f'{caught}/{len(cases)} negative controls caught')
    sys.exit(0 if ok and caught == len(cases) else 1)


if __name__ == '__main__':
    main()
