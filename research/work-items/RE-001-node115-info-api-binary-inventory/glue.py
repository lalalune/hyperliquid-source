"""Rule R2 on drop glue, by the body: it uses only the pointer (or the pointer and a length), calls only release code at every depth, reaches a free or an
indirect drop, and holds no first-party line, derive text or name. Nothing here reads the registry. New code, MIT."""
import capstone
from capstone import x86 as X

FREE = {0x635de30: 'sdallocx'}
END = {0x1680cab: 'panic in cleanup', 0x63f0a50: '_Unwind_Resume'}
PANIC = range(0x1680c00, 0x1682000)  # the cold panic entry points of core; drop glue of the sysroot maps has unwrap checks that end there
ALLOCATE = {0x6355830: 'malloc', 0x63554b0: 'calloc'}
ARGUMENT = {n: r for r, names in {'rsi': 'rsi esi sil', 'rdx': 'rdx edx dl', 'rcx': 'rcx ecx cl', 'r8': 'r8 r8d', 'r9': 'r9 r9d'}.items() for n in names.split()}
DEPTH = 8


class Glue:
    def __init__(self, b, blind=False):
        self.b, self.memo, self.blind = b, {}, blind
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def body(self, a):
        """-> direct branch targets, number of indirect calls, argument registers read before they are written (without rdi)"""
        b, out, calls, args, seen = self.b, [], 0, set(), set()
        for i in self.md.disasm(b.image.read('.text', a, b.size[a]), a):
            branch = i.group(X.X86_GRP_CALL) or i.group(X.X86_GRP_JUMP)
            zero = i.mnemonic in ('xor', 'pxor') and len(set(i.op_str.split(', '))) == 1
            read, written = i.regs_access()
            if not zero and not branch:
                args |= {ARGUMENT[n] for n in map(i.reg_name, read) if n in ARGUMENT} - seen
            seen |= {ARGUMENT[n] for n in map(i.reg_name, written) if n in ARGUMENT}
            if i.group(X.X86_GRP_CALL):
                seen |= set(ARGUMENT.values())
            for o in i.operands if branch else ():
                if o.type == X.X86_OP_MEM and o.mem.base == X.X86_REG_RIP:
                    out.append(b.image.relative.get(i.address + i.size + o.mem.disp))
                elif o.type == X.X86_OP_IMM:
                    if not a <= o.imm < b.end[a]:
                        out.append(o.imm)
                elif i.group(X.X86_GRP_CALL):
                    calls += 1
        return out, calls, args

    def ask(self, a, depth=0):
        """-> (only release code, reaches a free, first reason against it)"""
        # The verdict depends on depth (the DEPTH budget and which argument
        # registers are allowed), so the memo is keyed by depth as well: a
        # function first reached past the budget must not poison a later
        # shallow ask of the same function.
        if a not in self.b.end or depth > DEPTH:
            return False, False, 'leaves the code that is read'
        if (a, depth) in self.memo:
            return self.memo[a, depth]
        self.memo[a, depth] = True, False, ''  # a recursive drop
        targets, free, args = self.body(a)
        free, against = bool(free), ''
        if self.b.types[a] or self.b.first_party(a):
            against = 'holds a text or a line'
        elif args - {'rsi'} and not depth or args - {'rsi', 'rdx'}:
            against = 'takes ' + ' '.join(sorted(args))
        for t in targets:
            if against:
                break
            if t is None or t in END or t in PANIC:
                continue  # None: an import, which the caller of ask() reports with the calls
            if t in FREE:
                free = True
            elif t in ALLOCATE:
                against = 'allocates'
            else:
                ok, more, _ = self.ask(t, depth + 1)
                free |= more
                against = '' if ok else 'calls %#x' % t
        self.memo[a, depth] = not against, free and not self.blind, against
        return self.memo[a, depth]

    def is_glue(self, a):
        ok, free, _ = self.ask(a)
        return ok and free
