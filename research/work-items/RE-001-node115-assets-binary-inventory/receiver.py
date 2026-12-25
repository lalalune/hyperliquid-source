"""Which arguments of a function are read as SpotMeta or PerpMeta, and what else it reads (rule R4). Nothing here reads the registry. New code, MIT.

A forward data flow over the instructions of one body, without its unwind paths: registers and stack slots hold the address `argument + offset` or nothing; at a join the possibilities are united.
trace(b, a) -> reads and writes through each argument, by offset, and what is handed to each callee.
"""
import collections

ARGS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
GONE = ('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11')
WIDE = {**{'e' + x: 'r' + x for x in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp')}, **{'r%d' % n + s: 'r%d' % n for n in range(8, 16) for s in 'dwb'},
        **{x + 'l': 'r' + x + 'x' for x in 'abcd'}, **{x + 'x': 'r' + x + 'x' for x in 'abcd'}, **{x + 'l': 'r' + x for x in ('si', 'di', 'bp')}}
Trace = collections.namedtuple('Trace', 'reads writes hands')
_seen = {}


def trace(b, a):
    if a not in _seen:
        _seen[a] = _trace(b, a)
    return _seen[a]


def _trace(b, a):
    import capstone
    from capstone import x86 as X
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(b.image.read('.text', a, b.size[a]), a))
    at = {i.address: k for k, i in enumerate(code)}
    reads, writes, hands = (collections.defaultdict(set) for _ in range(3))
    start = {r: frozenset([(r, 0)]) for r in ARGS} | {'rsp': 0}
    into, work, turns = {0: start}, [0], 0
    full = lambda r: WIDE.get(r, r)  # noqa: E731

    def send(k, state):
        if k is None or k >= len(code):
            return
        old = into.get(k)
        if old is None:
            into[k] = dict(state)
            work.append(k)
            return
        new = {r: old.get(r, frozenset()) | state.get(r, frozenset()) if r != 'rsp' else old['rsp'] for r in set(old) | set(state)}
        if new != old:
            into[k] = new
            work.append(k)
    while work and turns < 60000:
        turns += 1
        k = work.pop()
        i, s = code[k], dict(into[k])
        ops = i.operands
        name = lambda r: full(i.reg_name(r)) if r else ''  # noqa: E731

        def slot(m):
            return ('at', s['rsp'] + m.disp) if name(m.base) == 'rsp' and not m.index else None
        for o in ops:
            if o.type == X.X86_OP_MEM and i.id != X.X86_INS_LEA:
                for arg, off in s.get(name(o.mem.base), ()) if name(o.mem.base) != 'rsp' else ():
                    if o.access & 1:
                        reads[arg].add((off + o.mem.disp, bool(o.mem.index)))
                    if o.access & 2:
                        writes[arg].add((off + o.mem.disp, bool(o.mem.index)))
        put = None
        if i.id in (X.X86_INS_MOV, X.X86_INS_MOVABS) and len(ops) == 2:
            d, e = ops
            value = frozenset()
            if e.type == X.X86_OP_REG and e.size == 8:
                value = s.get(name(e.reg), frozenset()) if name(e.reg) != 'rsp' else frozenset()
            elif e.type == X.X86_OP_MEM and e.size == 8 and slot(e.mem):
                value = s.get(slot(e.mem), frozenset())
            if d.type == X.X86_OP_REG:
                put = (name(d.reg), value)
            elif slot(d.mem):
                put = (slot(d.mem), value)
        elif i.id == X.X86_INS_LEA and ops[1].mem.base and not ops[1].mem.index and name(ops[1].mem.base) != 'rsp':
            put = (name(ops[0].reg), frozenset((g, o + ops[1].mem.disp) for g, o in s.get(name(ops[1].mem.base), ())))
        elif i.id == X.X86_INS_ADD and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_IMM and name(ops[0].reg) != 'rsp':
            put = (name(ops[0].reg), frozenset((g, o + ops[1].imm) for g, o in s.get(name(ops[0].reg), ())))
        elif i.mnemonic.startswith('cmov') and ops[1].type == X.X86_OP_REG:
            put = (name(ops[0].reg), s.get(name(ops[0].reg), frozenset()) | s.get(name(ops[1].reg), frozenset()))
        if put:
            s[put[0]] = put[1]
        elif i.id == X.X86_INS_PUSH:
            s['rsp'] -= 8
            s['at', s['rsp']] = s.get(name(ops[0].reg), frozenset()) if ops[0].type == X.X86_OP_REG and name(ops[0].reg) != 'rsp' else frozenset()
        elif i.id == X.X86_INS_POP:
            s[name(ops[0].reg)] = s.get(('at', s['rsp']), frozenset())
            s['rsp'] += 8
        elif i.id in (X.X86_INS_ADD, X.X86_INS_SUB) and ops[0].type == X.X86_OP_REG and name(ops[0].reg) == 'rsp' and ops[1].type == X.X86_OP_IMM:
            s['rsp'] += ops[1].imm if i.id == X.X86_INS_ADD else -ops[1].imm
        elif not i.group(X.X86_GRP_CALL):
            for r in i.regs_access()[1]:
                if name(r) in s and name(r) != 'rsp':
                    s[name(r)] = frozenset()
        out = i.group(X.X86_GRP_JUMP)
        to = ops[0].imm if ops and ops[0].type == X.X86_OP_IMM and (out or i.group(X.X86_GRP_CALL)) else None
        if i.group(X.X86_GRP_CALL) or out and to not in at:
            key = to
            if key is None and ops and ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_RIP:
                key = b.image.relative.get(i.address + i.size + ops[0].mem.disp)
            key = 'pointer' if key is None else key
            for n, r in enumerate(ARGS):
                for v in s.get(r, ()):
                    hands[key].add((n, *v))
            for r in GONE:
                s[r] = frozenset()
        if out and to in at:
            send(at[to], s)
        if out and to is None and i.id == X.X86_INS_JMP:  # a jump table: every block that nothing else reaches may follow
            for q in table_targets(b, a, at):
                send(at[q], s)
        if not (i.id == X.X86_INS_JMP or i.group(X.X86_GRP_RET) or i.id in (X.X86_INS_UD2, X.X86_INS_INT3)):
            send(k + 1, s)
    return Trace(dict(reads), dict(writes), dict(hands))


def table_targets(b, a, at):
    """Targets of the jump tables of a body: 4-byte offsets in .rodata from an address that the body loads."""
    import struct
    im, out = b.image, set()
    for _, kind, to, _ in b.row[a].refs:
        if kind == 'lea' and im.inside('.rodata', to, 8):
            n = 0
            while im.inside('.rodata', to + 4 * n, 4) and n < 512:
                t = to + struct.unpack('<i', im.read('.rodata', to + 4 * n, 4))[0]
                if t not in at:
                    break
                out.add(t)
                n += 1
    return out


LINES = {('l1/src/spot_meta.rs', 119): ('SpotMeta', {0x20, 0x28}), ('l1/src/spot_meta.rs', 1055): ('SpotMeta', {0x20, 0x28}), ('l1/src/spot_meta.rs', 590): ('SpotMeta', {0x8, 0x10}),
         ('l1/src/perp_meta.rs', 163): ('PerpMeta', {0x8, 0x10, 0x50})}
SIZE = {'SpotMeta': 0x360, 'PerpMeta': 0x60}  # the writers of the two types read nothing behind these offsets
CAPACITY = {0, 0x18}  # both types start with a Vec (capacity, pointer, length) and hold another list at 0x18; no method that borrows them reads a capacity, an iterator does
SMALL = {0, 8, 0x10}  # a word, a slice or a String


def plain(offsets):
    return {o for o, indexed in offsets if not indexed}


def fits(kind, seen):
    return bool(seen) and 0x10 < max(seen) < SIZE[kind] and not seen & CAPACITY


class Receivers:
    """why: (function, argument) -> (SpotMeta or PerpMeta, how it is proved). An argument is proved by a line of the methods that index tokens, spot_infos or
    universe, inlined on a pointer that is read at the offsets of that list and nowhere outside the type; or because a function with a proved argument hands the
    same pointer on and the callee reads it at offsets of the type."""

    def __init__(self, b, starts):
        self.b, self.why = b, {}
        for a in starts:
            lines = {(x[0], x[1]) for x in b.locations[a]} & set(LINES)
            if not lines or b.size[a] > 3000:
                continue
            t = trace(b, a)
            for g, offsets in t.reads.items():
                seen = plain(offsets)
                got = {LINES[x][0] for x in lines if LINES[x][1] <= seen and fits(LINES[x][0], seen)}
                if len(got) == 1:
                    self.why[a, g] = got.pop(), 'inlines its index line and reads it at ' + self.few(seen)
        new = list(self.why)
        while new:
            a, g = new.pop()
            for to, given in trace(b, a).hands.items():
                for n, arg, off in given:
                    if to in b.end and b.size[to] <= 3000 and arg == g and not off and (to, ARGS[n]) not in self.why:
                        seen = plain(trace(b, to).reads.get(ARGS[n], ()))
                        if fits(self.why[a, g][0], seen):
                            self.why[to, ARGS[n]] = self.why[a, g][0], 'gets it from %#x and reads it at ' % a + self.few(seen)
                            new.append((to, ARGS[n]))

    @staticmethod
    def few(seen):
        return ' '.join('%#x' % o for o in sorted(seen)[:8])

    def others(self, a, skip, depth=0):
        """Arguments besides `skip` that are read as more than a word, a slice or a String, or written, here or in the functions they are handed to."""
        t, out = trace(self.b, a), set()
        for g in ARGS:
            if g in skip:
                continue
            wrote = t.writes.get(g, ())
            if plain(t.reads.get(g, ())) - SMALL - (plain(wrote) if g == 'rdi' else set()) or g != 'rdi' and wrote:
                out.add(g)
        for to, given in t.hands.items():
            if to in self.b.end and to != a and depth < 3 and self.b.size[to] <= 3000:
                below = self.others(to, (), depth + 1)
                out |= {arg for n, arg, off in given if ARGS[n] in below and arg not in skip}
        return out

    def method(self, a):
        """(type, argument, why) when the function works on one SpotMeta or PerpMeta and on no other state"""
        got = [(g, *self.why[a, g]) for g in ARGS if (a, g) in self.why]
        if len(got) != 1 or self.others(a, (got[0][0],)):
            return None
        return got[0][1], got[0][0], got[0][2]
