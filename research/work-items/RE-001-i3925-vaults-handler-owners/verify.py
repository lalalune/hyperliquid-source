#!/usr/bin/env python3
"""Which component owns the eight open functions around the vaults list of node #115? Static; prints offline.log.

Every line is derived from the instructions of #115 by flow.py. The registry is not read.
"""
import csv, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
sys.dont_write_bytecode = True
sys.path[:0] = [str(HERE), str(ROOT / 'research/work-items/RE-001-node115-function-owners'), str(ROOT / 'tools')]
from decode import Image  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from flow import Flow  # noqa: E402

# handler, account wrapper, closure body, distribution handler, tag-52 lookup; one line per copy of the state layout
COPIES = [(0x2bdd3b0, 0x2c3c800, 0x2c3d6a0, 0x2bddac0, 0x2bef4a0),
          (0x54a45a0, 0x5591200, 0x559ac10, 0x54a53c0, 0x54cb960),
          (0x54a4cb0, 0x558f9e0, 0x559e900, 0x54a6000, 0x54cb650)]
ADDRESS, HOLDING, AMOUNT, DISTRIBUTE, MODIFY, USER_ROW = 0x46dba10, 0x3694920, 0x44a9430, 0x44a97b0, 0x44ad030, 0x369a210
FILE = 'l1/src/exchange/impl_vault.rs'


class Node:
    def __init__(self):
        self.im = Image()
        self.end = {r['start']: r['end'] for r in fde_extents(self.im.data)[1]}
        self.cache = {}

    def code(self, a):
        return self.im.read('.text', a, self.end[a] - a)

    def flow(self, a, code=None):
        if code is not None:
            return Flow(code, a)
        if a not in self.cache:
            self.cache[a] = Flow(self.code(a), a)
        return self.cache[a]

    def calls(self, f, to):
        """(address, {argument: value}) of every call of `to`, direct or through a relocated slot."""
        return [(at, regs) for at, (t, slot, regs, _) in sorted(f.calls.items()) if (t or self.im.relative.get(slot)) == to]

    def offsets(self, f, root):
        return {v[1] for v, _, _ in f.uses.values() if v[0] == root}

    def lines(self, a, f):
        out = set()
        for i in f.ins.values():
            for o in i.operands:
                if o.type == 3 and o.mem.base and i.reg_name(o.mem.base) == 'rip' and (at := self.im.location(i.address + i.size + o.mem.disp)):
                    out.add(at)
        return out

    def users(self, targets):
        """Every place in .text with a call or jump of one of the targets, and every relocated pointer to one."""
        base, off, size, _ = self.im.sections['.text']
        text, out = self.im.data[off:off + size], {t: [] for t in targets}
        for op in (b'\xe8', b'\xe9'):
            p = text.find(op)
            while p >= 0 and p + 5 <= size:
                t = base + p + 5 + struct.unpack_from('<i', text, p + 1)[0]
                if t in out:
                    out[t].append(base + p)
                p = text.find(op, p + 1)
        slots = {t: [s for s, x in self.im.relative.items() if x == t] for t in targets}
        return out, slots


def after(f, at):
    """Instructions that can run after the call at `at`."""
    import capstone.x86 as X
    seen, todo = set(), [at + f.ins[at].size]
    while todo:
        a = todo.pop()
        if a in seen or a not in f.states:
            continue
        seen.add(a)
        i = f.ins[a]
        if i.id in (X.X86_INS_RET, X.X86_INS_UD2):
            continue
        if i.group(X.X86_GRP_JUMP):
            todo.append(i.operands[0].imm)
            if i.id == X.X86_INS_JMP:
                continue
        todo.append(a + i.size)
    return seen


def hand_off(node, handler, wrapper, body, code=None):
    """The state and the closure that the handler makes reach the closure body. Gives the error, or None."""
    f = node.flow(handler, code)
    c = node.calls(f, wrapper)
    if len(c) != 1 or c[0][1].get('rsi') != ('rsi', 0) or c[0][1].get('r8', ('',))[0] != 'sp':
        return 'the handler does not pass its own state and a record of its frame'
    top = c[0][1]['r8'][1]
    made = {v[1] - top + k for v, size, how in f.uses.values() if v[0] == 'sp' and how == 'write' for k in range(size)}
    if f.calls[c[0][0]][3].get(top + 0x68) != ('rdx', 0):
        return 'the word +0x68 of the record is not the creator (rdx) of the handler'
    w = node.calls(node.flow(wrapper), body)
    if len(w) != 2 or any(r.get('rsi') != ('r8', 0) or r.get('rdx') != ('rsi', 0) for _, r in w):
        return 'the wrapper does not pass the record and the state on'
    read = node.offsets(node.flow(body), 'rsi')
    if not {o + k for o in read for k in range(8)} <= made:
        return 'the closure body reads a word that the handler does not write'
    if not node.offsets(node.flow(body), '*rsi+0x68') == {0, 16}:
        return 'the closure body does not read a 20-byte key through the word +0x68'
    return None


def main():
    node, bad = Node(), []
    say = lambda ok, text: (print(('ok   ' if ok else 'FAIL ') + text, flush=True), None if ok else bad.append(text))  # noqa: E731
    hx = lambda s: ' '.join('%#x' % x for x in sorted(s))  # noqa: E731
    print('1. createVault: the closure that the handler makes has a line of ' + FILE, flush=True)
    users, slots = node.users([w for c in COPIES for w in c[1:3]])
    for h, w, b, _, _ in COPIES:
        say(hand_off(node, h, w, b) is None, '%#x passes its state (rsi) and a record of its frame to %#x, which passes both to %#x (two calls); the record holds the creator' % (h, w, b))
        inside = lambda a, x: a <= x < node.end[a]  # noqa: E731
        say(len(users[w]) == 1 and inside(h, users[w][0]) and not slots[w], '%#x has one user in #115, %#x' % (w, h))
        say(len(users[b]) == 2 and all(inside(w, x) for x in users[b]) and not slots[b], '%#x has one user in #115, %#x' % (b, w))
        say((FILE, 154, 63) in node.lines(b, node.flow(b)), '%#x holds %s:154:63' % (b, FILE))
        say(not node.offsets(node.flow(h), 'rsi') - node.offsets(node.flow(b), 'rdx'), '%#x uses no offset of the state that %#x does not use: %s' % (h, b, hx(node.offsets(node.flow(h), 'rsi'))))
    print('2. distribution: the same state is the receiver, and it is used after the vault has been changed', flush=True)
    for (_, _, b, d, t), count in zip(COPIES, (9, 14, 14)):
        f, g = node.flow(d), node.flow(t)
        own = node.offsets(f, 'rsi')
        say(len(own) >= 15 and not own - node.offsets(node.flow(b), 'rdx'), '%#x reads its state (rsi) at %d offsets, all of them used by %#x: %s' % (d, len(own), b, hx(own)))
        (at, _), = node.calls(f, DISTRIBUTE)
        later = after(f, at)
        used = {v[1] for a, (v, _, _) in f.uses.items() if a in later and v[0] == 'rsi'}
        passed = {regs[r][1] for a, (_, _, regs, _) in f.calls.items() if a in later for r in regs if regs[r][0] == 'rsi'}
        say(len(used | passed) == count, 'after Vault::distribute (%#x) it still uses %d offsets: %s' % (at, len(used | passed), hx(used | passed)))
        (at, _), = node.calls(g, MODIFY)
        later = after(g, at)
        say(not any(v[0] == 'rsi' for a, (v, _, _) in g.uses.items() if a in later), 'the tag-52 lookup %#x uses nothing of the state after Vault::modify' % t)
    print('3. the address function', flush=True)
    f = node.flow(ADDRESS)
    say(node.offsets(f, 'rsi') == {0, 16} and node.offsets(f, 'rdx') == {8, 0x18, 0x20, 0x30, 0x38, 0x40}, '%#x reads a 20-byte key (rsi) and all fields of the request (rdx) but the fee tag; no state and no vault' % ADDRESS)
    say(all([(r['rsi'], r['rdx']) for _, r in node.calls(node.flow(h), ADDRESS)] == [(('rdx', 0), ('rcx', 0))] for h, *_ in COPIES), 'the three handlers pass their second and third argument, not the state')
    print('4. the holding value', flush=True)
    f, g = node.flow(HOLDING), node.flow(AMOUNT)
    say(node.offsets(f, 'rsi') == node.offsets(f, 'r8') == {0, 8, 16, 24}, '%#x reads two maps, rsi and r8; no other state' % HOLDING)
    (at, r), = node.calls(g, HOLDING)
    say(r['r8'] == ('*rdi+0x10', 0x58) and [x['rdi'] for _, x in node.calls(g, USER_ROW)] == [('*rdi+0x10', 0)],
        'the caller passes the map at +0x58 of the object whose user row %#x looks up; nothing of a Vault' % USER_ROW)
    print('controls', flush=True)
    h, w, b = COPIES[0][:3]
    code = node.code(h)
    (at, _), = node.calls(node.flow(h), w)
    # mov rsi,[rsp+0x18] before the call becomes [rsp+0x20]; lea r8,[rsp+0x80] becomes [rsp+0x88]
    for was, now, text in ((b'\x48\x8b\x74\x24\x18', b'\x48\x8b\x74\x24\x20', 'another value as the state'), (b'\x4c\x8d\x84\x24\x80', b'\x4c\x8d\x84\x24\x88', 'the record moved by 8')):
        p = code.rfind(was, 0, at - h)
        say(p > 0 and hand_off(node, h, w, b, code[:p] + now + code[p + len(was):]) is not None, 'refused: ' + text)
    say(hand_off(node, h, COPIES[1][1], b) is not None, 'refused: the wrapper of another copy')
    say(bool(node.offsets(node.flow(COPIES[1][3]), 'rsi') - node.offsets(node.flow(COPIES[2][2]), 'rdx')), 'refused: the state offsets of the other layout')
    rows = list(csv.DictReader((HERE / 'decisions.tsv').open(), delimiter='\t'))
    say(all(int(r['bytes']) == node.end[int(r['start'], 16)] - int(r['start'], 16) for r in rows) and len(rows) == 8, 'decisions.tsv: 8 functions with the extents of their frame records, %d bytes' % sum(int(r['bytes']) for r in rows))
    print('%d failures' % len(bad), flush=True)
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())
