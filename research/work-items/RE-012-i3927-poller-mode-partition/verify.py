#!/usr/bin/env python3
"""Run-mode partition of the twin #115 startup pollers 0x2aeaef0 and 0x2cb6500.

For each poller it checks that the mode byte is tested once, that the mode-2 edge jumps straight to a join
the other arm also reaches, lists what only the validator arm runs (node_config.json, wallet key, a Mainnet
write-flag assertion), shows every launch call of the poller on the shared code after the join, carries the
mode and chain bytes to the alerter launcher 0x5a69e60, and evaluates the two decision fragments with the
shared interpreter tools/x86_115.py on exhaustive inputs. The binary is only read. Corruption controls must fail.

    python3 research/work-items/RE-012-i3927-poller-mode-partition/verify.py [--write]
"""

import hashlib
import importlib.util
import itertools
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'research/work-items/RE-012-i3927-validator-gossip-fallback/verify.py'
HELPER_SHA256 = 'c9a2365273347de059f0cdc56e952d67a47b19007f412ceb26a9e6ca11f82dc7'
if hashlib.sha256(HELPER.read_bytes()).hexdigest() != HELPER_SHA256:
    print(f'FAIL: helper {HELPER.relative_to(ROOT)} changed; re-pin HELPER_SHA256 after review')
    sys.exit(1)
_spec = importlib.util.spec_from_file_location('gossip_fallback', HELPER)
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)
H = G.H
Fail, need, Elf, decode, reach = G.Fail, G.need, G.Elf, G.decode, G.reach
x86 = H.x86
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

# Executor stores of the mode byte (parent +0x248) right before each poller call.
EXECUTORS = {
    0x2AEAEF0: [(0x2AE4604, 'c6834802000002', 2, 0x2AE4627), (0x2AE5469, 'c6834802000001', 1, 0x2AE548C)],
    0x2CB6500: [(0x2CDE6D0, '41c6854802000002', 2, 0x2CDE6F4), (0x2CDF567, '41c6854802000001', 1, 0x2CDF58B)],
}
POLLERS = {
    0x2AEAEF0: dict(entry=(0x2AEAF5E, 0x2AEAF6D), mode_cmp=0x2AEB5D8, join=0x2AEBB0A, other=0x2AEB5E2,
                    alerter=0x2AEBE8A, flags=0x2AEB927, decide=0x2AEBA5F, ok=0x2AEBAAE, panic=0x2AEE5D9,
                    future=0x2AF0660),
    0x2CB6500: dict(entry=(0x2CB656E, 0x2CB657D), mode_cmp=0x2CB6BF8, join=0x2CB712A, other=0x2CB6C02,
                    alerter=0x2CB74AA, flags=0x2CB6F47, decide=0x2CB707F, ok=0x2CB70CE, panic=0x2CB9B3E,
                    future=0x2CBBBE0),
}
# Calls that start long-lived work, from RE-012-i3927-forever-service-census and -thread-forever-census.
LAUNCHES = {0x15D63C0: 'thread launcher', 0x15D6310: 'struct wrapper', 0x15D6730: 'tokio handoff',
            0x15D6EF0: 'optional-name wrapper', 0x4EC71B0: 'node artifact updater (thread)',
            0x5A69E60: 'time lock alerters (threads)', 0x5A6CBC0: 'node slow abci_state driver (thread)',
            0x2AD5600: 'validator connection listener', 0x2AD5280: 'gossip connection listener',
            0x2A90F00: 'update outcome meta cache', 0x2A911A0: 'node_evm_request_handler'}
# Calls expected only on the validator arm.
VALIDATOR_ONLY = {0x2C7EE90: 'node_config.json FileModTimeTracker constructor', 0x15AE7F0: 'wallet key parser',
                  0x16A22E0: 'address derivation', 0x2387B20: 'set iterator next'}
PANIC_SLOTS = {0x1680C30: ('rdi', 'esi', 'r8'), 0x1680E60: ('rdi', 'esi', 'rdx')}
ALERTER = 0x5A69E60
ALERT_FROM, ALERT_LAUNCH, ALERT_SKIP = 0x5A69EE6, 0x5A69F30, 0x5A6A4EB


def target_of(elf, insn):
    op = insn.operands[0]
    if op.type == x86.X86_OP_IMM:
        return op.imm
    if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
        return elf.relative.get(insn.address + insn.size + op.mem.disp)
    return None


def text(i):
    return f'{i.mnemonic} {i.op_str}'


def ranges(insns, addrs):
    out, start, prev = [], None, None
    for a in sorted(addrs):
        if start is None:
            start = a
        elif a != prev:
            out.append((start, prev))
            start = a
        prev = a + insns[a].size
    out.append((start, prev))
    return [[f'{a:#x}', f'{b:#x}'] for a, b in out]


def location(elf, va):
    path_ptr = elf.relative.get(va)
    need(path_ptr is not None, f'Location {va:#x} has no RELATIVE path pointer')
    size, line, col = struct.unpack('<QII', elf.read(va + 8, 16))
    return f'{elf.read(path_ptr, size).decode()}:{line}:{col}'


def panic_message(elf, insns, site, regs):
    """Last writers of the message, length and Location registers inside the block before the panic call."""
    addrs = sorted(a for a in insns if a < site)
    found = {}
    for a in reversed(addrs[-12:]):
        i = insns[a]
        if i.mnemonic in ('call', 'jmp') or i.mnemonic.startswith('j'):
            break
        ops = i.operands
        if len(ops) == 2 and ops[0].type == x86.X86_OP_REG:
            name = i.reg_name(ops[0].reg)
            if name in regs and name not in found:
                if i.mnemonic == 'lea' and ops[1].mem.base == x86.X86_REG_RIP:
                    found[name] = a + i.size + ops[1].mem.disp
                elif i.mnemonic == 'mov' and ops[1].type == x86.X86_OP_IMM:
                    found[name] = ops[1].imm
    need(all(r in found for r in regs), f'panic arguments at {site:#x}: {found}')
    msg, n, loc = (found[r] for r in regs)
    return elf.read(msg, n).decode(), location(elf, loc)


def poller_record(elf, extents, lo, p):
    hi = extents[lo]
    insns = decode(elf, lo, hi)
    cmp, je = insns[p['mode_cmp']], insns[p['mode_cmp'] + 4]
    need(cmp.bytes.hex() == '807b3802', f'{p["mode_cmp"]:#x} is not cmp byte [rbx+0x38], 2')
    need(je.mnemonic == 'je' and je.operands[0].imm == p['join'] and je.address + je.size == p['other'],
         f'mode branch at {je.address:#x}: {text(je)}')
    # Every operand [rbx+0x38] of the FDE (syntactic census; rbx holds the poller state on these paths).
    uses = [a for a, i in insns.items() for op in i.operands
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RBX and op.mem.index == 0 and op.mem.disp == 0x38]
    need(sorted(uses) == sorted([p['entry'][1] - 4, p['mode_cmp'], p['join']]),
         f'{lo:#x} [rbx+0x38] operands {[hex(a) for a in sorted(uses)]}')
    rj, ij, ej = reach(insns, lo, hi, [p['join']])
    ro, io, eo = reach(insns, lo, hi, [p['other']])
    need(not (ij or ej or io or eo), f'{lo:#x} arms have indirect or external edges')
    need(p['join'] in ro and rj <= ro, f'{lo:#x} validator arm does not contain the join closure')
    only = ro - rj
    calls = {}
    for a in sorted(only):
        if insns[a].mnemonic == 'call':
            calls[a] = target_of(elf, insns[a])
    need(set(VALIDATOR_ONLY) <= set(calls.values()), f'{lo:#x} validator-only calls {sorted(map(hex, filter(None, calls.values())))}')
    chain_cmp = [a for a in only if text(insns[a]) == 'cmp byte ptr [rbx + 0x72], 3']
    need(len(chain_cmp) == 1, f'{lo:#x} chain test in the validator arm: {chain_cmp}')
    skip = insns[chain_cmp[0] + 4]
    need(skip.mnemonic == 'jne' and skip.operands[0].imm == p['ok'], f'{lo:#x} non-Mainnet skip {text(skip)}')
    listed = [a for a in only if p['flags'] < a < p['decide'] and text(insns[a]) == f'jmp {p["ok"]:#x}']
    need(len(listed) == 1, f'{lo:#x} allow-list hit does not skip the assertion: {listed}')
    panics = {}
    for a, t in calls.items():
        if t in PANIC_SLOTS:
            panics[f'{a:#x}'] = panic_message(elf, insns, a, PANIC_SLOTS[t])
    need(insns[p['panic']].address in only and insns[p['decide']].address in only, f'{lo:#x} assertion blocks not arm-only')
    launches, shared_launch = [], True
    for a, i in sorted(insns.items()):
        if i.mnemonic in ('call', 'jmp'):
            t = target_of(elf, i)
            if t in LAUNCHES:
                launches.append([f'{a:#x}', LAUNCHES[t], 'shared' if a in rj else 'validator-only' if a in only else 'unreached'])
                shared_launch &= a in rj
    need(shared_launch and len(launches) == 9, f'{lo:#x} launch calls {launches}')
    future = [a for a, t in ((a, target_of(elf, i)) for a, i in insns.items() if i.mnemonic == 'call') if t == p['future']]
    need(len(future) == 1 and future[0] in rj, f'{lo:#x} startup future call {future}')
    return insns, rj, only, {
        'fde': [f'{lo:#x}', f'{hi:#x}'], 'instructions': len(insns),
        'mode_test': f'{p["mode_cmp"]:#x} cmp byte ptr [rbx + 0x38], 2; je {p["join"]:#x}',
        'rbx_0x38_operands': [f'{a:#x} {text(insns[a])}' for a in sorted(uses)],
        'join_closure_instructions': len(rj), 'validator_arm_instructions': len(ro),
        'validator_only_instructions': len(only), 'validator_only_ranges': ranges(insns, only),
        'validator_only_calls': [[f'{a:#x}', f'{t:#x}' if t else 'indirect', VALIDATOR_ONLY.get(t, '')]
                                 for a, t in sorted(calls.items())],
        'validator_only_panics': panics, 'mainnet_test': f'{chain_cmp[0]:#x}',
        'startup_future_call': f'{future[0]:#x} (shared)', 'launch_calls': launches,
    }


def carry(elf, insns, lo, p):
    """Mode byte (+0x28) and chain byte (+0x70) from the poller entry to the alerter call (helper byte tracker)."""
    t = H.Carry()
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    t.mem[('S', 0x28)] = 'mode'
    t.mem[('S', 0x70)] = 'chain'
    for a in sorted(a for a in insns if p['entry'][0] <= a < p['entry'][1]):
        t.step(insns[a])
    need(t.mem.get(('S', 0x38)) == 'mode' and t.mem.get(('S', 0x72)) == 'chain', f'{lo:#x} entry copy')
    t.reg = {'rbx': ('ptr', 'S', 0), 'rsp': ('ptr', 'SP', 0)}
    t.ptrmem = {('SP', 0x10): ('ptr', 'S', 0)}
    for a in sorted(a for a in insns if p['join'] <= a < p['alerter']):
        t.step(insns[a])
    rsi, rdi = t.reg.get('rsi'), t.reg.get('rdi')
    need(rsi == ('ptr', 'S', 0x140) and t.mem.get(('S', 0x140)) == 'mode', f'{lo:#x} alerter rsi {rsi}')
    need(rdi and rdi[0] == 'bytes' and rdi[1].get(0) == 'chain', f'{lo:#x} alerter edi {rdi}')
    need(target_of(elf, insns[p['alerter']]) == ALERTER, f'{lo:#x} alerter call')
    return {'mode_bytes': sorted(f'+{a:#x}' for (s, a), g in t.mem.items() if s == 'S' and g == 'mode'),
            'alerter_rsi': 'S+0x140 (byte 0 = mode)', 'alerter_edi_byte0': 'chain (S+0x70)'}


def fragment_inputs(insns, p, only):
    """Stack offsets the assertion reads, and the instructions that put the flag bytes there."""
    first, fifth = insns[p['decide']], [insns[a] for a in sorted(insns) if a >= p['decide']][4]
    need(first.op_str.startswith('xmm0, xmmword ptr [rsp + ') and first.mnemonic == 'movdqa', f'{text(first)}')
    need(fifth.mnemonic == 'movzx' and fifth.op_str.startswith('edx, byte ptr [rsp + '), f'{text(fifth)}')
    a, b = first.operands[1].mem.disp, fifth.operands[1].mem.disp
    arm = [insns[x] for x in sorted(only)]
    pre = [insns[x] for x in sorted(insns) if p['mode_cmp'] - 0x40 <= x < p['mode_cmp']]
    lines = {text(i) for i in arm + pre}
    for want in ('mov r13, qword ptr [rbx + 0x60]', 'movq xmm1, r13', f'movdqa xmmword ptr [rsp + {a:#x}], xmm1',
                 'movzx r14d, byte ptr [rbx + 0x60]', f'mov byte ptr [rsp + {b:#x}], r14b', 'lea r15, [rbx + 0x78]'):
        need(want in lines, f'producer {want!r} missing')
    # No other writer of those registers or stack bytes on the validator arm before the assertion.
    for i in arm:
        if i.address >= p['decide']:
            continue
        for r in i.regs_access()[1]:
            name = i.reg_name(r)
            if name in ('r12', 'r12d', 'r12w', 'r12b', 'r13', 'r13d', 'r13w', 'r13b', 'r15', 'r15d', 'r15w', 'r15b'):
                need(p['flags'] <= i.address < p['flags'] + 15, f'{i.address:#x} writes {name} outside the flag split')
        for op in i.operands:
            if op.type == x86.X86_OP_MEM and op.access & H.capstone.CS_AC_WRITE and op.mem.base == x86.X86_REG_RSP:
                lo_, hi_ = op.mem.disp, op.mem.disp + op.size
                hits = (lo_ < a + 4 and a < hi_) or (lo_ < b + 1 and b < hi_)
                need(not hits or text(i) in (f'movdqa xmmword ptr [rsp + {a:#x}], xmm1', f'mov byte ptr [rsp + {b:#x}], r14b'),
                     f'{i.address:#x} overwrites an assertion input')
    return a, b


def machine(image):
    m = X.Machine(image)
    m.regs = [X.POISON] * 16
    m.regs[X.RSP] = X.STACK_TOP - 0x8000
    return m


def run_to(m, pc, stops, limit=200):
    while pc not in stops:
        limit -= 1
        need(limit > 0, 'fragment step limit')
        pc = m.step(X.decode(m.read_code, pc))
    return pc


def assertion_table(image, p, a, b):
    rows = []
    for bits in itertools.product((0, 1), repeat=5):
        for some in (False, True):
            m = machine(image)
            word = sum(v << (8 * k) for k, v in enumerate(bits))
            m.regs[X.R13] = word
            end = run_to(m, p['flags'], {p['flags'] + 15})
            need(end == p['flags'] + 15, 'flag split')
            sp = m.regs[X.RSP]
            m.memory.write(sp + a, 8, word)
            m.memory.write(sp + a + 8, 8, 0)
            m.memory.write(sp + b, 1, bits[0])
            m.regs[X.R15] = X.HEAP_BASE
            m.memory.write(X.HEAP_BASE, 8, 0x10 if some else 0x8000000000000000)
            end = run_to(m, p['decide'], {p['ok'], p['panic']})
            rows.append((bits, some, end == p['panic']))
    return rows


def alerter_table(image):
    rows = []
    for tag, value, chain, mode in itertools.product((0, 1), (0, 1, 2), range(4), (1, 2)):
        if tag == 1 and value:
            continue
        m = machine(image)
        sp = m.regs[X.RSP]
        m.memory.write(sp + 0x14, 4, chain)
        m.memory.write(sp + 0x18, 1, tag)
        m.memory.write(sp + 0x19, 1, value)
        obj, vt, fn = X.HEAP_BASE, X.HEAP_BASE + 0x40, 0xFEED0000
        m.memory.write(sp + 0x20, 8, obj)
        m.memory.write(obj, 8, vt)
        m.memory.write(vt, 8, fn)
        m.slots[fn] = lambda mm: None
        m.regs[X.RBX] = X.HEAP_BASE + 0x80
        m.memory.write(X.HEAP_BASE + 0x80, 1, mode)
        end = run_to(m, ALERT_FROM, {ALERT_LAUNCH, ALERT_SKIP})
        rows.append((tag, value, chain, mode, end == ALERT_LAUNCH))
    return rows


# 0x2aeaef0 only: the tracker returned by 0x2c7ee90 into rsp+0x3e0 is copied (0x80 bytes) to rsp+0x3210; its +0x30
# (ValidatorConfig +0x18) feeds the key parser and its +0x68 word is displayed as an anyhow::Error and dropped.
TRACKER_USE = [
    (0x2AEB611, 'cmp qword ptr [rsp + 0x3e0], rax'), (0x2AEB627, 'movaps xmmword ptr [rsp + 0x3280], xmm0'),
    (0x2AEB61F, 'movups xmm0, xmmword ptr [rsp + 0x450]'), (0x2AEB65F, 'movdqu xmm0, xmmword ptr [rsp + 0x3e0]'),
    (0x2AEB69E, 'movdqa xmmword ptr [rsp + 0x3210], xmm0'), (0x2AEB683, 'movapd xmmword ptr [rsp + 0x3240], xmm3'),
    (0x2AEB6A7, 'cmp qword ptr [rsp + 0x3278], 0'), (0x2AEB6B6, 'lea rax, [rsp + 0x3278]'),
    (0x2AEB768, 'movdqa xmm0, xmmword ptr [rsp + 0x3240]'), (0x2AEB771, 'movdqa xmm1, xmmword ptr [rsp + 0x3250]'),
    (0x2AEB783, 'movdqa xmmword ptr [rsp + 0x1bd0], xmm0'), (0x2AEB77A, 'movdqa xmmword ptr [rsp + 0x1be0], xmm1'),
    (0x2AEB794, 'lea rsi, [rsp + 0x1bd0]'), (0x2AEB79C, 'call 0x15ae7f0'),
    (0x2AEBAEC, 'mov rdi, qword ptr [rsp + 0x3278]'), (0x2AEBAF9, 'mov rax, qword ptr [rdi]'),
    (0x2AEBAFC, 'call qword ptr [rax]'),
]
TRACKER_LEAS = {0x2AEB6F7: 0x29B0270, 0x2AEB706: 0x443C67}
WARNING = b'(Last load of FileModTimeTracker failed: '


def tracker_use(elf, insns, only):
    for va, want in TRACKER_USE:
        need(va in only and text(insns[va]) == want, f'tracker use {va:#x}: {text(insns[va]) if va in insns else None}')
    for va, target in TRACKER_LEAS.items():
        i = insns[va]
        need(i.mnemonic == 'lea' and va + i.size + i.operands[1].mem.disp == target, f'tracker lea {va:#x}')
    need(elf.read(0x443C67, len(WARNING)) == WARNING, 'tracker warning template')
    return {'copy': 'rsp+0x3e0 (0x80 bytes) -> rsp+0x3210', 'key_argument': 'tracker +0x30 (ValidatorConfig +0x18), 32 bytes',
            'last_load_error': 'tracker +0x68: nonzero -> Display 0x29b0270 in template 0x443c67, dropped via vtable slot 0',
            'checked_instructions': len(TRACKER_USE) + len(TRACKER_LEAS)}


def derive(data, extents, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == G.DIGEST, 'target digest mismatch')
    elf, image = Elf(data), X.Image(data)
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': G.DIGEST}, 'pollers': {}}
    for lo, p in POLLERS.items():
        execs = []
        for va, hexbytes, mode, call in EXECUTORS[lo]:
            H.exact(elf, va, hexbytes, f'mode store {mode}')
            ci = G.insn_at(elf, call)
            need(ci.mnemonic == 'call' and ci.operands[0].imm == lo, f'{call:#x} does not call {lo:#x}')
            execs.append([f'{va:#x}', mode, f'{call:#x}'])
        insns, rj, only, row = poller_record(elf, extents, lo, p)
        row['executor_mode_stores'] = execs
        row['carry'] = carry(elf, insns, lo, p)
        if lo == 0x2AEAEF0:
            row['tracker_use'] = tracker_use(elf, insns, only)
        a, b = fragment_inputs(insns, p, only)
        table = assertion_table(image, p, a, b)
        bad = [r for r in table if r[2] != (any(r[0]) or r[1])]
        need(not bad, f'{lo:#x} assertion table differs from "panic iff a flag is set or the option is Some": {bad[:3]}')
        row['mainnet_assertion'] = {'inputs': f'bytes poller+0x60..+0x64 (via [rsp+{a:#x}], [rsp+{b:#x}], r12, r13), '
                                              'Option word at poller+0x78 (r15)',
                                    'cases': len(table), 'panics': sum(r[2] for r in table),
                                    'rule': 'panic iff any of the five bytes is 1 or the option is Some'}
        rec['pollers'][f'{lo:#x}'] = row
    alert = alerter_table(image)
    model = [(t, v, c, md, (v == 1) if t == 0 and v in (0, 1) else (c == 3 and md != 2)) for t, v, c, md, _ in alert]
    need([r[4] for r in alert] == [r[4] for r in model], 'alerter launch table differs from the model')
    rec['alerter_gate'] = {
        'fragment': f'{ALERT_FROM:#x} -> launch {ALERT_LAUNCH:#x} / skip {ALERT_SKIP:#x}', 'cases': len(alert),
        'launches': sum(r[4] for r in alert),
        'rule': 'override read Ok(0|1) decides; Err or Ok(2) launches only when chain == 3 and mode != 2',
        'by_mode_chain3_no_override': {'run-validator (1)': True, 'run-non-validator (2)': False}}
    return rec


CONTROLS = [
    ('mode-2 edge retargeted to the validator arm', 0x2AEB5DC, b'\x0f\x84' + struct.pack('<i', 0x2AEB5E2 - 0x2AEB5E2)),
    ('validator-only node_config call moved to the thread launcher', 0x2AEB602,
     b'\xe8' + struct.pack('<i', 0x15D63C0 - 0x2AEB607)),
    ('Mainnet test immediate 3 -> 2 (twin)', None, b'\x02'),
    ('assertion "or al, dl" -> "and al, dl"', 0x2AEBA80, b'\x20\xd0'),
    ('alerter mode test immediate 2 -> 1', 0x5A69F04, b'\x01'),
    ('carry: alerter pointer +0x140 -> +0x148 (twin)', None, None),
    ('tracker error word +0x68 -> +0x60 (rsp+0x3278 -> 0x3270)', 0x2AEB6AB, struct.pack('<i', 0x3270)),
]


def mutated(image, va, patch):
    elf = Elf(image)
    data = bytearray(image)
    off = elf.off(va, len(patch))
    data[off:off + len(patch)] = patch
    return bytes(data)


def main():
    image = G.TARGET.read_bytes()
    need(hashlib.sha256(image).hexdigest() == G.DIGEST, 'target digest mismatch')
    _, fdes, _ = G.fde_extents(image)
    extents = {}
    for fde in fdes:
        extents.setdefault(fde['start'], fde['end'])
    rec = derive(image, extents)
    elf = Elf(image)
    twin = decode(elf, 0x2CB6500, extents[0x2CB6500])
    chain = [a for a, i in twin.items() if text(i) == 'cmp byte ptr [rbx + 0x72], 3']
    add = [a for a, i in twin.items() if POLLERS[0x2CB6500]['join'] < a < POLLERS[0x2CB6500]['alerter']
           and text(i) == 'add rax, 0x140']
    need(len(chain) == 1 and len(add) == 1, 'control anchors')
    results = []
    for name, va, patch in CONTROLS:
        if name.startswith('Mainnet'):
            va = chain[0] + 3
            need(elf.read(va, 1) == b'\x03', 'Mainnet immediate')
        elif name.startswith('assertion'):
            need(elf.read(va, 2) == b'\x08\xd0', 'or al, dl bytes')
        elif name.startswith('alerter'):
            need(elf.read(va, 1) == b'\x02', 'alerter immediate')
        elif name.startswith('tracker'):
            need(elf.read(va, 4) == struct.pack('<i', 0x3278), 'tracker displacement')
        elif va is None:
            va, patch = add[0] + 2, struct.pack('<i', 0x148)
            need(elf.read(va, 4) == struct.pack('<i', 0x140), 'add rax, 0x140 immediate')
        try:
            derive(mutated(image, va, patch), extents, authenticate=False)
            outcome = 'ACCEPTED'
        except Fail as exc:
            outcome = f'rejected: {exc}'
        except Exception as exc:  # a corrupted image may break decoding or emulation itself
            outcome = f'rejected: {type(exc).__name__}: {exc}'
        results.append({'control': name, 'patch_va': f'{va:#x}', 'outcome': outcome})
        need(outcome != 'ACCEPTED', f'corruption control accepted: {name}')
    rec['corruption_controls'] = results
    out = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(out)
    else:
        need((HERE / 'records.json').read_text() == out, 'records.json differs from the re-derived records')
    p = rec['pollers']
    print(f"OK: 2/2 pollers test the mode once; mode 2 jumps to a join the validator arm also reaches; "
          f"validator-only {p['0x2aeaef0']['validator_only_instructions']}/{p['0x2cb6500']['validator_only_instructions']} "
          f"instructions; 9+9 launch calls on shared code; Mainnet assertion {p['0x2aeaef0']['mainnet_assertion']['cases']}"
          f"+{p['0x2cb6500']['mainnet_assertion']['cases']} cases; alerter gate {rec['alerter_gate']['cases']} cases; "
          f"{len(results)}/{len(results)} controls rejected")


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
