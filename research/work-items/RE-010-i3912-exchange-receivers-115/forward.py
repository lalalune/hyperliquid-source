"""RE-010 #3912. Does the original pointer reach the transfer's USDC read?"""
import hashlib
from capstone import x86 as X
from receivers import SHA, GROUPS, features, receiver, body, check, capstone

# Receiver at entry in rdi, then rdi again, then rsi at the transfer.
CHAINS = (
    (0x2c25160, 0x2c219d0, 0x2bfdb2d),
    (0x555ad20, 0x5553c80, 0x54e9ddd),
    (0x555bee0, 0x5554170, 0x54e6cdd),
)


def flow(code, argument, omit=None):
    """Keep only full copies common to all incoming ordinary control-flow edges."""
    first = code[0].address
    index = {i.address: i for i in code}
    pending = [first]
    incoming = {first: (0, {argument})}

    def merge(at, sp, copies):
        if at not in index:
            return
        if at in incoming:
            old_sp, old = incoming[at]
            check(old_sp == sp, ('stack delta', hex(at)))
            copies = copies & old
            if copies == old:
                return
        incoming[at] = sp, copies
        pending.append(at)

    while pending:
        va = pending.pop()
        i = index[va]
        sp, before = incoming[va]
        copies = before.copy()
        op = i.operands

        def reg(n):
            name = i.reg_name(n)
            return receiver.WIDE.get(name, name)

        def place(arg):
            if arg.type == X.X86_OP_REG:
                return reg(arg.reg)
            if arg.type == X.X86_OP_MEM and arg.mem.base == X.X86_REG_RSP:
                check(not arg.mem.index, ('indexed stack access', hex(va)))
                return sp + arg.mem.disp

        def kill(lo, size):
            copies.difference_update(range(lo - 7, lo + size))

        if i.mnemonic in ('ret', 'ud2', 'int3'):
            continue
        if i.mnemonic.startswith('j'):
            check(op[0].type == X.X86_OP_IMM, ('indirect jump', hex(va)))
            merge(op[0].imm, sp, copies)
            if i.mnemonic == 'jmp':
                continue
        elif i.mnemonic == 'call':
            copies.difference_update(receiver.GONE)
        elif i.mnemonic == 'push':
            sp -= 8
            kill(sp, 8)
        elif i.mnemonic == 'pop':
            copies.discard(place(op[0]))
            sp += 8
        elif i.mnemonic in ('add', 'sub') and place(op[0]) == 'rsp':
            check(op[1].type == X.X86_OP_IMM, 'stack adjustment')
            sp += op[1].imm * (1 if i.mnemonic == 'add' else -1)
        else:
            for r in i.regs_access()[1]:
                check(reg(r) != 'rsp', hex(va))
                copies.discard(reg(r))
            for arg in op:
                if arg.type == X.X86_OP_MEM and arg.access & 2 and place(arg) is not None:
                    kill(place(arg), arg.size)
            if (va != omit and i.mnemonic == 'mov' and op[0].size == op[1].size == 8
                    and place(op[1]) in before and place(op[0]) is not None):
                copies.add(place(op[0]))
        merge(va + i.size, sp, copies)
    return incoming


def main():
    check(hashlib.sha256(features.scan.TARGET.read_bytes()).hexdigest() == SHA, 'node')
    print(SHA, 'capstone', capstone.__version__)
    b = features.Binary()
    for (outer, helper, read), transfer in zip(CHAINS, GROUPS['transfer'], strict=True):
        for start, target, arg, out, count in (
            (outer, helper, 'rdi', 'rdi', 2),
            (helper, transfer, 'rdi', 'rsi', 1),
            (transfer, None, 'rsi', 'rdx', 1),
        ):
            code = body(b, start)
            check(not b.taken[start] and not b.slots[start], 'address escape')
            if target:
                uses = [i for i in code if i.mnemonic == 'call' and
                        i.operands[0].type == X.X86_OP_IMM and i.operands[0].imm == target]
            else:
                uses = [i for i in code if i.address == read]
                off = 0x4dd8 if outer == 0x555bee0 else 0x4268
                check(uses[0].mnemonic == 'cmp' and uses[0].op_str ==
                      f'rcx, qword ptr [rdx + {off:#x}]', 'wrong field')
            check(len(uses) == count, 'site count')
            linked = flow(code, arg)
            for i in uses:
                check(out in linked[i.address][1], ('lost argument', hex(i.address)))
                print(f'  {arg} -> {out} at {i.address:#x} {i.mnemonic} {i.op_str}')
            # Discard a particular pointer copy and require at least one use to fail.
            for i in code:
                if i.mnemonic != 'mov' or not i.op_str.endswith(', ' + arg):
                    continue
                altered = flow(code, arg, i.address)
                if any(out not in altered[u.address][1] for u in uses):
                    print(f'  detected lost copy at {i.address:#x} {i.mnemonic} {i.op_str}')
                    break
            else:
                raise ValueError('no detected change')


if __name__ == '__main__':
    main()
