#!/usr/bin/env python3
"""RE-012 node #115: what the startup join helper compares the local chain byte with.

Re-derives from the pinned ELF that the join helper 0x56467d0 compares its fourth argument
(the gossip startup future's byte F+0x959, the local GossipConfigInner.chain) exactly once and
directly with byte +0xb9a of the box returned by the state builder 0x3c13610, that a mismatch
writes result tag 0x43, and that the builder's input is the value word the decode thread stored
into the join packet (packet +0x18, written from the thread body's output +8).

It also re-derives the builder hop. The builder returns a new 0x42c8-byte box whose first 0xba0
bytes are its input's first 0xba0 bytes, unchanged. The materializer 0x3c2e860 writes them with
one memcpy from the input, and the builder copies the materializer's whole frame output into the
box. So [box+0xb9a] is the decoded state's own +0xb9a byte.

The flow engine (CFG, forward values, reaching definitions with bound register roles, store
writers carrying their source operand) is the one of RE-012-node115-startup-join-input-sources,
loaded from that packet and pinned by digest. Static only: the target is read as bytes and
decoded with Capstone; it is never executed or emulated.

    python3 research/work-items/RE-012-node115-startup-join-chain-compare/verify.py
    python3 research/work-items/RE-012-node115-startup-join-chain-compare/verify.py --write
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE / 'records.json'
ENGINE = ROOT / 'research/work-items/RE-012-node115-startup-join-input-sources/verify.py'
ENGINE_SHA256 = '12fb39c4d0aeec7f4e9de28d6f9cb6e1f3f48ebf9867a8ca949675e118cadf07'


def load_engine():
    raw = ENGINE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ENGINE_SHA256:
        print(f'FAIL: engine {ENGINE.relative_to(ROOT)} does not match its pinned digest')
        sys.exit(1)
    spec = importlib.util.spec_from_file_location('join_input_engine', ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load_engine()
need, h, text, x86 = v.need, v.h, v.text, v.x86

JOIN, JOIN_END = 0x56467d0, 0x56471a8          # join helper FDE
JOIN_SLOT = 0x64e7388                          # slot called at the poll's join site
CALL_SITE = 0x2ad9fcc                          # call of the join helper in the startup poll
BUILDER_SLOT, BUILDER = 0x64e73a0, 0x3c13610   # state builder
CMP = 0x5646ba8                                # cmp byte ptr [rax + 0xb9a], r15b
EXIT_JNE, EXIT_STORE = 0x5646bb7, 0x5646c37    # mismatch edge and its tag store
ALLOC_SLOT, ALLOC = 0x64df480, 0x6355830       # allocation slot used by the spawn helper and the builder
BODY_SLOT = 0x64e86b0
BUILDER_END = 0x3c136ed                        # builder FDE end
MATERIALIZE_SLOT, MATERIALIZE = 0x64e9630, 0x3c2e860   # state materializer called by the builder
MATERIALIZE_END = 0x3c2f45b
FREE_SLOT, FREE = 0x64df4a0, 0x635de30         # deallocation slot (pointer, size, flags)
HEAD = 0xba0                                   # bytes the materializer copies from its input
BOX = 0x42c8                                   # size of the box the builder returns
INPUT_BOX = 0x27a8                             # size of the input box the builder frees


def insn_is(f, a, expect, what):
    got = text(f.insns[a])
    need(got == f'{h(a)} {expect}', f'instruction at {h(a)} ({what}): {got}')
    return {'at': h(a), 'insn': got, 'meaning': what}


def entry_hop(f, use, reg, what):
    """reg at use is an incoming argument: no definition reaches it and the only root is the entry."""
    use_insn, role = v.bind(f, use, reg, what, 'reaching')
    d, roots = f.reg_defs(use, reg)
    need(not d and roots == {f.lo},
         f'reaching {reg} at {h(use)} ({what}): {sorted(text(f.insns[a]) for a in d)} roots {[h(r) for r in roots]}')
    return {'use': h(use), 'use_insn': use_insn, 'role': role, 'reg': reg, 'defs': [], 'source': 'function entry',
            'meaning': what}


def base_hop(f, use, reg, disp, expect, what):
    """The plain store at use writes through base register reg at displacement disp; reg's reaching definitions."""
    i = f.insns[use]
    mems = [op for op in i.operands if op.type == x86.X86_OP_MEM]
    need(v.plain_store(i) and len(mems) == 1 and v.canon(i, mems[0].mem.base) == reg and mems[0].mem.index == 0
         and mems[0].mem.disp == disp, f'store base at {h(use)} ({what}): {text(i)}')
    d, roots = f.reg_defs(use, reg)
    got = sorted(text(f.insns[a]) for a in d)
    need(not roots and got == sorted(expect), f'reaching {reg} at {h(use)} ({what}): {got} roots {[h(r) for r in roots]}')
    return {'use': h(use), 'use_insn': text(i), 'role': f'store base +{h(disp)}', 'reg': reg, 'defs': got,
            'meaning': what}


def uses_of(f, a, reg, expect, what):
    """Every normal-flow instruction that reads reg while the definition at a is the live one."""
    seen, todo, uses = set(), list(f.succ[a]), set()
    while todo:
        b = todo.pop()
        if b in seen or b not in f.state:
            continue
        seen.add(b)
        i = f.insns[b]
        if reg in {v.canon(i, r) for r in i.regs_access()[0]}:
            uses.add(b)
        if f.writes_reg(b, reg):
            continue
        todo.extend(f.succ[b])
    got = sorted(text(f.insns[b]) for b in uses)
    need(got == sorted(expect), f'uses of the {reg} definition at {h(a)} ({what}): {got}')
    return {'definition': text(f.insns[a]), 'reg': reg, 'uses': got, 'meaning': what}


def slot_target(elf, f, a, slot, target, what):
    i = f.insns[a]
    need(i.mnemonic == 'call' and i.operands[0].type == x86.X86_OP_MEM and v.rip_target(i, i.operands[0]) == slot
         and elf.relocated(slot) == target, f'call at {h(a)} ({what}): {text(i)}')
    return {'at': h(a), 'insn': text(i), 'slot': h(slot), 'target': h(target), 'meaning': what}


def call_site(elf, ext):
    """The poll passes byte F+0x959 as the helper's fourth argument (ecx)."""
    f, resume, _ = v.poll_function(elf, ext)
    return [
        slot_target(elf, f, CALL_SITE, JOIN_SLOT, JOIN, 'the startup poll calls the join helper'),
        v.reg_hop(f, CALL_SITE, 'rcx', ['0x2ad9ec1 movzx ecx, byte ptr [rbx + 0x959]'], 'fourth argument'),
        v.load_hop(f, 0x2ad9ec1, 'F', 0x959, 1, 'the argument byte is F+0x959'),
        v.x_hop(f, resume, 0x2ad9ec1, 0x959, 1, ['store 0x2ad8679 [0x959/1] <- cl'], False,
                'F+0x959 at the join window = the local GossipConfigInner.chain store'),
    ]


def join_helper(elf, ext):
    need(ext.get(JOIN) == JOIN_END, 'join helper FDE extent')
    f = v.Flow(elf, JOIN, JOIN_END, {'rdi': ('OUT', 0), 'rsi': ('H', 0)})
    rec = {'fde': [h(JOIN), h(JOIN_END)], 'instructions': len(f.insns)}
    rec['compare'] = [
        insn_is(f, CMP, 'cmp byte ptr [rax + 0xb9a], r15b', 'the only compare of the chain argument'),
        v.reg_hop(f, CMP, 'r15', ['0x56467e9 mov r15d, ecx'], 'compared register = fourth argument'),
        entry_hop(f, 0x56467e9, 'rcx', 'ecx arrives from the caller'),
        uses_of(f, 0x56467e9, 'r15', ['0x5646ba8 cmp byte ptr [rax + 0xb9a], r15b'],
                'the argument byte is read once, by the compare, and nowhere else'),
        v.value(f, CMP, 'rax', ['ret 0x5646ba2'], 'compared memory byte = +0xb9a of the builder result'),
        slot_target(elf, f, 0x5646ba2, BUILDER_SLOT, BUILDER, 'state builder'),
        v.reg_hop(f, 0x5646ba2, 'rdi', ['0x5646b9f mov rdi, r12'], 'builder input'),
        v.reg_hop(f, 0x5646b9f, 'r12', ['0x5646881 mov r12, qword ptr [rax + 0x18]'], 'input = packet +0x18'),
        v.reg_hop(f, 0x5646881, 'rax', ['0x5646857 mov rax, qword ptr [rsp + 0x38]'], 'packet = [rsp+0x38]'),
        v.slot_hop(f, 0x5646857, 0x38, 8, ['store 0x56467fd [0x30/16] <- xmm0'], '[rsp+0x38] = handle word 1'),
        v.reg_hop(f, 0x56467fd, 'xmm0', ['0x56467fa movups xmm0, xmmword ptr [rsi]'], 'handle words 0 and 1'),
        entry_hop(f, 0x56467fa, 'rsi', 'rsi is the join-handle argument'),
    ]
    need(f.succ[EXIT_JNE] == [EXIT_STORE, EXIT_JNE + f.insns[EXIT_JNE].size], f'mismatch edge {f.succ[EXIT_JNE]}')
    need(f.preds(EXIT_STORE) == [EXIT_JNE], f'tag 0x43 store predecessors {[h(p) for p in f.preds(EXIT_STORE)]}')
    # Straight line cmp -> mov -> mov -> jne: the two pinned movs below do not write flags.
    need(f.succ[CMP] == [0x5646baf] and f.succ[0x5646baf] == [0x5646bb4] and f.succ[0x5646bb4] == [EXIT_JNE],
         'flags of the compare reach the jne on a straight line')
    rec['exit'] = [
        insn_is(f, 0x5646baf, 'mov r12, qword ptr [rsp + 0x18]', 'between compare and branch: no flag write'),
        insn_is(f, 0x5646bb4, 'mov rbp, r14', 'between compare and branch: no flag write'),
        insn_is(f, EXIT_JNE, 'jne 0x5646c37', 'byte differs'),
        insn_is(f, EXIT_STORE, 'mov byte ptr [r13], 0x43', 'result tag 0x43, the only predecessor is the jne'),
        base_hop(f, EXIT_STORE, 'r13', 0, ['0x56467ef mov r13, rdi'], 'through the output pointer'),
        entry_hop(f, 0x56467ef, 'rdi', 'rdi is the output argument'),
        insn_is(f, 0x5646bb9, 'lea rdi, [rsp + 0x80]', 'equal: falls through to the digest step'),
    ]
    return rec


def thread_main(elf, ext):
    """The boxed thread main stores the body's output +0..+0x10 (tag, value) at packet +0x10..+0x20."""
    need(ext.get(v.MAIN) == v.MAIN_END, 'thread main FDE extent')
    m = v.Flow(elf, v.MAIN, v.MAIN_END, {'rdi': ('O', 0)})
    return [
        base_hop(m, 0x2dd6988, 'r12', 0x10, ['0x2dd6972 mov r12, qword ptr [rbx + 0x20]'], 'packet +0x10 via closure +0x20'),
        v.value(m, 0x2dd6972, 'rbx', ['O+0x0'], 'rbx = the closure'),
        v.reg_hop(m, 0x2dd6988, 'xmm0', ['0x2dd6984 movaps xmm0, xmmword ptr [rsp]'], 'packet +0x10..+0x20 = [rsp]'),
        v.slot_hop(m, 0x2dd6984, 0, 0x10, ['store 0x2dd6921 [0x0/16] <- xmm0'], '[rsp]'),
        v.reg_hop(m, 0x2dd6921, 'xmm0', ['0x2dd6919 movaps xmm0, xmmword ptr [rsp + 0x90]'], '[rsp] = body output +0..+0x10'),
        v.slot_hop(m, 0x2dd6919, 0x90, 0x10, ['call 0x2dd6913 slot 0x64e86b0 via rdi+0x90,rsi+0x70'], 'written by the body call'),
        v.value(m, 0x2dd6913, 'rdi', ['SP+0x90'], 'body output buffer'),
        slot_target(elf, m, 0x2dd6913, BODY_SLOT, v.BODY, 'thread body'),
        v.exact(elf, 0x4d991da, '807c243009' '7509' 'b044' '488b4c2438',
                'body: decoder tag 9 -> output tag 0x44 with the decoder value'),
        v.exact(elf, 0x4d99231, 'b038' '488b5310' '49895658' '0f1003' '410f114648' '418806' '49894e08',
                'body: output +0 = tag, +8 = value, +0x48..+0x60 = the vector'),
    ]


def spawn(elf, ext):
    """The spawn helper puts one 0x78-byte allocation in closure +0x20 and in handle word 1."""
    need(ext.get(v.SPAWN) == v.SPAWN_END, 'spawn helper FDE extent')
    g = v.Flow(elf, v.SPAWN, v.SPAWN_END, {'rdi': ('O', 0)})
    need(elf.relocated(ALLOC_SLOT) == ALLOC, 'allocation slot')
    return [
        v.exact(elf, 0x2d4719f, 'bf78000000' 'ff15d6827903', 'allocate 0x78 bytes through slot 0x64df480: the packet'),
        v.slot_hop(g, 0x2d47394, 0x10, 8, ['store 0x2d47212 [0x10/8] <- rax'], 'packet spill'),
        v.value(g, 0x2d47212, 'rax', ['ret 0x2d471a4'], 'spilled packet = the 0x78-byte allocation'),
        insn_is(g, 0x2d4739c, 'mov qword ptr [r14 + 8], rax', 'handle word 1'),
        v.value(g, 0x2d4739c, 'rax', ['ret 0x2d471a4'], 'handle word 1 = the packet'),
        v.reg_hop(g, 0x2d4739c, 'rax', ['0x2d47394 mov rax, qword ptr [rsp + 0x10]'], 'reloaded from the spill'),
        base_hop(g, 0x2d4739c, 'r14', 8, ['0x2d46fae mov r14, rdi'], 'through the output pointer'),
        v.slot_hop(g, 0x2d472dc, 0x70, 8, ['store 0x2d47251 [0x70/8] <- rax'], 'closure +0x20 slot'),
        v.value(g, 0x2d47251, 'rax', ['ret 0x2d471a4'], 'closure +0x20 = the packet'),
        v.reg_hop(g, 0x2d472ed, 'xmm2', ['0x2d472dc movaps xmm2, xmmword ptr [rsp + 0x70]'], 'closure box +0x20..+0x30'),
        base_hop(g, 0x2d472ed, 'rax', 0x20, ['0x2d472c3 call qword ptr [rip + 0x37981b7]'], 'into the 0x40-byte closure box'),
        v.exact(elf, 0x2d472be, 'bf40000000' 'ff15b7817903', 'the closure box is a 0x40-byte allocation'),
    ]


def frame(f, prologue, epilogue, size, what):
    """rsp is constant between the prologue and the epilogue. On normal flow the only non-call
    instructions that write rsp are the pinned prologue and epilogue, and the prologue subtracts
    what the epilogue adds. The engine names every frame address relative to that constant rsp."""
    got = [text(f.insns[a]) for a in f.order if a in f.state and f.insns[a].mnemonic != 'call'
           and 'rsp' in {v.canon(f.insns[a], r) for r in f.insns[a].regs_access()[1]}]
    need(got == prologue + epilogue, f'frame of {h(f.lo)} ({what}): rsp writers {got}')

    def total(rows, op):
        return sum(int(r.rsplit(', ', 1)[1], 16) for r in rows if f' {op} rsp, ' in r)
    need(total(prologue, 'sub') == total(epilogue, 'add') == size,
         f'frame of {h(f.lo)} ({what}): sub {h(total(prologue, "sub"))} add {h(total(epilogue, "add"))}')
    return {'function': h(f.lo), 'rsp_writers': got, 'frame_bytes': h(size), 'meaning': what}


def untouched(f, use, space, lo, n, what):
    """No store, copy or pointer-taking call writes [space+lo, +n) on any path from the entry to use."""
    w, roots = f.mem_defs(use, space, lo, n)
    got = sorted(v.fmt(e) for e in w)
    need(not got and roots == {f.lo},
         f'object {space}+{h(lo)}/{h(n)} at {h(use)} ({what}): {got} roots {[h(r) for r in roots]}')
    return {'use': h(use), 'range': f'{space}+{h(lo)}/{h(n)}', 'writers': [], 'reaches': 'function entry',
            'meaning': what}


def returned(f, ret, expect, what):
    """ret is the only return on normal flow and rax there holds exactly the expected value."""
    rets = [a for a in f.order if a in f.state and f.insns[a].mnemonic == 'ret']
    need(rets == [ret], f'returns of {h(f.lo)}: {[h(a) for a in rets]}')
    got = v.vals(f.at(ret, 'rax'))
    need(got == sorted(expect), f'rax at {h(ret)} ({what}): {got}')
    return {'at': h(ret), 'insn': text(f.insns[ret]), 'reg': 'rax', 'values': got, 'meaning': what}


def copy_call(f, a, what):
    i = f.insns[a]
    need(i.mnemonic == 'call' and f.call_kind(f.state[a], i) == ('memcpy', v.MEMCPY_SLOT),
         f'memcpy at {h(a)} ({what}): {text(i)}')
    return {'at': h(a), 'insn': text(i), 'callee': f'memcpy (GLOB_DAT {h(v.MEMCPY_SLOT)})', 'meaning': what}


def dominates(f, d, a, what):
    """Every normal-flow path from the entry to a passes through d."""
    seen, todo = set(), [f.lo]
    while todo:
        b = todo.pop()
        if b in seen or b == d:
            continue
        seen.add(b)
        todo.extend(f.succ[b])
    need(a not in seen, f'{h(d)} does not dominate {h(a)} ({what})')
    return {'dominator': text(f.insns[d]), 'of': text(f.insns[a]), 'meaning': what}


def after_copy(f, lo, ret, calls, what):
    """From lo to ret the builder runs a straight line that stores to no memory; its calls are pinned."""
    a, seen_calls = lo, []
    while True:
        i = f.insns[a]
        need(a in f.state and not v.stores(i), f'after the copy at {h(a)} ({what}): {text(i)}')
        if i.mnemonic == 'call':
            seen_calls.append(text(i))
        if a == ret:
            break
        nxt = a + i.size
        need(f.succ[a] == [nxt], f'after the copy at {h(a)} ({what}): successors {[h(s) for s in f.succ[a]]}')
        a = nxt
    need(seen_calls == calls, f'after the copy ({what}): calls {seen_calls}')
    return {'from': h(lo), 'to': h(ret), 'memory_stores': 0, 'calls': seen_calls, 'meaning': what}


def builder(elf, ext):
    """The builder materializes its input into its frame, copies the frame into a new box and frees the input."""
    need(ext.get(BUILDER) == BUILDER_END, 'builder FDE extent')
    f = v.Flow(elf, BUILDER, BUILDER_END, {'rdi': ('O', 0)})
    need(elf.relocated(ALLOC_SLOT) == ALLOC and elf.relocated(FREE_SLOT) == FREE, 'allocation and free slots')
    rec = {'fde': [h(BUILDER), h(BUILDER_END)], 'instructions': len(f.insns), 'normal_flow': len(f.state)}
    rec['frame'] = frame(
        f, [text(f.insns[a]) for a in (0x3c13610, 0x3c13612, 0x3c13613, 0x3c13622, 0x3c13631, 0x3c13640, 0x3c1364f)],
        [text(f.insns[a]) for a in (0x3c136a2, 0x3c136a9, 0x3c136aa, 0x3c136ac)], BOX,
        'two pushes, four probed pages, 0x2c8 more; the body runs at one rsp')
    rec['materialize'] = [
        slot_target(elf, f, 0x3c13665, MATERIALIZE_SLOT, MATERIALIZE, 'the builder calls the materializer'),
        v.value(f, 0x3c13665, 'rdi', ['SP+0x0'], 'materializer output = the builder frame at rsp'),
        v.value(f, 0x3c13665, 'rsi', ['O+0x0'], 'materializer input = the builder input (rdi at entry)'),
        untouched(f, 0x3c13665, 'O', 0, HEAD, 'the input head is unchanged from entry to the call'),
    ]
    rec['box'] = [
        slot_target(elf, f, 0x3c13670, ALLOC_SLOT, ALLOC, 'allocate the result box'),
        v.value(f, 0x3c13670, 'rdi', [f'imm {h(BOX)}'], 'box size = the frame size'),
        insn_is(f, 0x3c13679, 'je 0x3c136ad', 'a null box goes to the allocation-failure call and ud2'),
        copy_call(f, 0x3c13689, 'copy the frame into the box'),
        v.value(f, 0x3c13689, 'rdi', ['ret 0x3c13670'], 'destination = the new box'),
        v.value(f, 0x3c13689, 'rsi', ['SP+0x0'], 'source = the materializer output'),
        v.value(f, 0x3c13689, 'rdx', [f'imm {h(BOX)}'], 'length = the whole frame, which covers the head'),
        v.slot_hop(f, 0x3c13689, 0, HEAD, ['call 0x3c13665 slot 0x64e9630 via rdi+0x0'],
                   'the copied head was last written by the materializer call'),
        dominates(f, 0x3c13689, 0x3c136ac, 'the box is filled before every return'),
        after_copy(f, 0x3c1368f, 0x3c136ac, ['0x3c13699 call qword ptr [rip + 0x28cbe01]'],
                   'nothing writes memory between the copy and the return'),
        slot_target(elf, f, 0x3c13699, FREE_SLOT, FREE, 'free the input box'),
        v.value(f, 0x3c13699, 'rdi', ['O+0x0'], 'freed pointer = the builder input, not the box'),
        v.value(f, 0x3c13699, 'rsi', [f'imm {h(INPUT_BOX)}'], 'freed size'),
        returned(f, 0x3c136ac, ['ret 0x3c13670'], 'the builder returns the box'),
    ]
    return rec


def materializer(elf, ext):
    """The materializer's output head is one memcpy of its input head, and neither is written otherwise."""
    need(ext.get(MATERIALIZE) == MATERIALIZE_END, 'materializer FDE extent')
    g = v.Flow(elf, MATERIALIZE, MATERIALIZE_END, {'rdi': ('O', 0), 'rsi': ('F', 0)})
    pushes = (0x3c2e860, 0x3c2e861, 0x3c2e863, 0x3c2e865, 0x3c2e867, 0x3c2e869)
    epilogue = (0x3c2f2c3, 0x3c2f2ca, 0x3c2f2cb, 0x3c2f2cd, 0x3c2f2cf, 0x3c2f2d1, 0x3c2f2d3, 0x3c2f2d4)
    rec = {'fde': [h(MATERIALIZE), h(MATERIALIZE_END)], 'instructions': len(g.insns), 'normal_flow': len(g.state)}
    rec['frame'] = frame(
        g, [text(g.insns[a]) for a in pushes + (0x3c2e86a, 0x3c2e879, 0x3c2e888, 0x3c2e897)],
        [text(g.insns[a]) for a in epilogue], 0x3c88, 'six pushes, three probed pages, 0xc88 more; one body rsp')
    rec['head'] = [
        copy_call(g, 0x3c2f00a, 'the head copy (memcpy through r13)'),
        v.value(g, 0x3c2f00a, 'rdi', ['O+0x0'], 'destination = output +0'),
        v.value(g, 0x3c2f00a, 'rsi', ['F+0x0'], 'source = input +0'),
        v.value(g, 0x3c2f00a, 'rdx', [f'imm {h(HEAD)}'], 'length 0xba0'),
        untouched(g, 0x3c2f00a, 'F', 0, HEAD, 'the input head is unchanged from entry to the copy'),
        v.obj_hop(g, 0x3c2f2d4, 'O', 0, HEAD, ['memcpy 0x3c2f00a dst+0x0 n 0xba0 src F+0x0'],
                  'at the return the output head was last written by the copy, on every path'),
        v.census_hop(g, 'O', 0, HEAD, ['memcpy 0x3c2f00a dst+0x0 n 0xba0 src F+0x0'],
                     'no other store or copy in the FDE writes the output head'),
        v.census_hop(g, 'F', 0, HEAD, [], 'no store or copy in the FDE writes the input head'),
        returned(g, 0x3c2f2d4, ['O+0x0'], 'the materializer returns its output pointer'),
    ]
    # The census and the walks see every store and copy only if each destination resolves to a
    # tracked object: none on normal flow may write through an address of unknown origin.
    unresolved = []
    for a in g.order:
        if a not in g.state:
            continue
        i, st = g.insns[a], g.state[a]
        if i.mnemonic == 'call':
            if g.call_kind(st, i)[0] == 'memcpy':
                dst = g.memcpy_args(st)[0]
                if dst is None or any(d[0] not in v.PTR for d in dst):
                    unresolved.append(text(i))
            continue
        for op in v.stores(i):
            av = g.addr_vals(st, i, op)
            if av is None or any(d[0] not in v.PTR for d in av):
                unresolved.append(text(i))
    need(not unresolved, f'materializer writes through unresolved addresses: {unresolved[:5]}')
    rec['unresolved_writes'] = 0
    return rec


def derive(data, ext, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == v.DIGEST, 'target digest')
    elf = v.Elf(data)
    need(elf.plt_name(v.UNWIND_RESUME) == '_Unwind_Resume', 'resume stub')
    need(v.MEMCPY_SLOT in elf.globdat and elf.dynsym_name(elf.globdat[v.MEMCPY_SLOT]) == 'memcpy', 'memcpy slot')
    return {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': v.DIGEST, 'size': len(data)},
            'engine': {'path': str(ENGINE.relative_to(ROOT)), 'sha256': ENGINE_SHA256},
            'call_site': call_site(elf, ext),
            'join_helper': join_helper(elf, ext),
            'thread_main': thread_main(elf, ext),
            'spawn': spawn(elf, ext),
            'builder': builder(elf, ext),
            'materializer': materializer(elf, ext)}


CONTROLS = [  # (VA, replacement bytes, substring of the expected rejection, what the mutation does)
    (0x56467eb, 'd7', 'reaching r15 at 0x5646ba8', 'r15 takes edx (the height) instead of ecx'),
    (0x56467ec, '4d89fc', 'uses of the r15 definition', 'the chain byte also feeds r12'),
    (0x5646bab, '9b', 'instruction at 0x5646ba8', 'compare reads +0xb9b'),
    (0x5646c3b, '44', 'instruction at 0x5646c37', 'mismatch writes tag 0x44'),
    (0x5646884, '20', 'reaching r12 at 0x5646b9f', 'builder input from packet +0x20'),
    (0x5646ba4, 'f0', 'call at 0x5646ba2', 'builder slot moved'),
    (0x2ad9ec4, '5a', 'reaching rcx at 0x2ad9fcc', 'poll passes F+0x95a'),
    (0x2dd698d, '18', 'store base at 0x2dd6988', 'thread main stores the body output at packet +0x18'),
    (0x2d47253, '4c', 'frame slot rsp+0x70', 'closure +0x20 takes rcx'),
    (0x3c13667, 'cd', 'call at 0x3c13665', 'the builder calls slot 0x64e9638'),
    (0x3c13664, 'ce', 'value of rsi at 0x3c13665', 'the materializer input comes from rcx'),
    (0x3c13656, '488917', 'object O+0x0/0xba0 at 0x3c13665', 'the builder stores into its input first'),
    (0x3c1367d, 'de', 'value of rsi at 0x3c13689', 'the box copies the input instead of the frame'),
    (0x3c1367f, '900b', 'value of rdx at 0x3c13689', 'the box copy is 0xb90 bytes'),
    (0x3c1369f, '4889d8', 'rax at 0x3c136ac', 'the builder returns its input'),
    (0x3c13697, '5290', 'frame of 0x3c13610', 'a push in the body moves rsp'),
    (0x3c13652, 'c0', 'frame of 0x3c13610', 'the prologue reserves 0x8 fewer bytes than the epilogue releases'),
    (0x3c2f000, '90', 'value of rdx at 0x3c2f00a', 'the head copy is 0xb90 bytes'),
    (0x3c2f006, 'ef', 'value of rdi at 0x3c2f00a', 'the head copy writes through rbp'),
    (0x3c2f009, 'fe', 'value of rsi at 0x3c2f00a', 'the head copy reads through r15'),
    (0x3c2e89e, '48894e0890', 'object F+0x0/0xba0 at 0x3c2f00a', 'the materializer stores into its input head'),
    (0x3c2e89a, '90', 'frame of 0x3c2e860', 'the materializer prologue reserves 0x8 more bytes'),
]


def main():
    write = '--write' in sys.argv[1:]
    data = v.TARGET.read_bytes()
    _, fdes, _ = v.fde_extents(data)
    ext = {f['start']: f['end'] for f in fdes}
    records = derive(data, ext)
    elf = v.Elf(data)
    outcomes = []
    for va, patch, reason, what in CONTROLS:
        try:
            derive(v.mutated(data, elf, va, patch), ext, authenticate=False)
        except v.Fail as exc:
            need(reason in str(exc), f'control {va:#x} rejected for another reason: {exc}')
            outcomes.append({'va': h(va), 'patch': patch, 'mutation': what, 'rejected': str(exc)})
            continue
        raise v.Fail(f'control {va:#x} ({what}) was accepted')
    records['corruption_controls'] = outcomes
    out = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        RECORDS.write_text(out)
    else:
        need(RECORDS.exists() and RECORDS.read_text() == out, 'records.json differs from the derived records')
    print(f'OK: authenticated {v.DIGEST[:16]}...; F+0x959 -> ecx -> r15b, read once by cmp [builder box+0xb9a] at '
          f'{h(CMP)}; mismatch -> tag 0x43 at {h(EXIT_STORE)}; builder input = packet +0x18 = decode-thread value; '
          f'box head [0, {h(HEAD)}) = input head via materializer memcpy 0x3c2f00a and box copy 0x3c13689; '
          f'{len(outcomes)}/{len(CONTROLS)} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except v.Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
