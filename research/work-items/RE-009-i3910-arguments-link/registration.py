"""Check the construction, two release paths and shared registration boundary."""
from elf_records import location, only
from machine import (BASE, LOC, SLOT, STATE, VTABLE, X86_OP_IMM, X86_OP_MEM, X86_OP_REG, after,
                     check, code, extent, landing, reg, relative, rip, target, text)
from transition import record, run

CTOR, ARC, SLOW = 0x16961b0, 0x1696780, 0x1697d00
GLUE1, GLUE2 = 0x1696730, 0x1697a60
STRICT, DROP, FALLBACK = 0x1560e30, 0x1570bf0, 0x1560ab0
KEY = b'\xc0\x02::\xc0\0'


def copies(fn, begin, end, mem):
    """Interpret just the two straight-line sequences of byte-preserving moves."""
    registers = {}
    pc = begin
    while pc < end:
        ins = fn[pc]
        check(ins.mnemonic in ('mov', 'movups', 'movaps', 'movdqu', 'movdqa'), 'unexpected copy')
        dst, src = ins.operands

        def addresses(op):
            check(op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment, 'simple memory')
            base = ins.reg_name(op.mem.base)
            check(base in ('rbx', 'rsp', 'rax'), 'copy base')
            return [(base, op.mem.disp + n) for n in range(op.size)]

        if src.type == X86_OP_IMM:
            values = list(src.imm.to_bytes(dst.size, 'little'))
        elif src.type == X86_OP_REG:
            values = registers[reg(ins, 1)]
        else:
            values = [mem[k] for k in addresses(src)]
        check(len(values) == dst.size, 'copy width')
        if dst.type == X86_OP_REG:
            registers[reg(ins)] = values
        else:
            mem.update(zip(addresses(dst), values))
        pc = after(ins)
    check(pc == end, 'copy endpoint')


def construction(img, ctor, strict, arc):
    fn = code(img, ctor)
    run(fn, ctor + 0x11, 'mov rbx, rdi', 'mov r14, qword ptr [rdi + 8]', 'mov r15, qword ptr [rdi + 0x10]')
    for pc, ins in fn.items():
        if ctor + 0x1c <= pc < ctor + 0x1a6:
            written = {ins.reg_name(r) for r in ins.regs_access()[1]}
            check(not written.intersection(('rbx', 'ebx', 'bx', 'bl', 'bh', 'r14', 'r14d', 'r14w', 'r14b',
                                            'r15', 'r15d', 'r15w', 'r15b')), 'saved path registers')
    name = fn[ctor + 0x1a6]
    check(name.mnemonic == 'lea' and reg(name) == 'rsi' and img.read(rip(name), 10) == b'OwnedDbDir',
          'registration group')
    p = run(fn, after(name), 'lea rdi, [rsp + 0x118]', 'mov edx, 0xa', 'mov rcx, r14', 'mov r8, r15')
    check(p == ctor + 0x1c0 and fn[p].mnemonic == 'call' and relative(img, rip(fn[p])) == strict,
          'strict registration')
    check(landing(img, ctor, fn[p]) == f'{ctor + 0x55a:#x}/0', 'duplicate releases path')
    path, token = [f'path.{i}' for i in range(24)], [f'token.{i}' for i in range(48)]
    mem = {('rbx', n): v for n, v in enumerate(path)}
    mem.update({('rsp', 0x118 + n): v for n, v in enumerate(token)})
    # Track padding as opaque bytes. Only the field bytes have Rust semantics.
    expected = list((1).to_bytes(8, 'little')) * 2 + path + token
    copies(fn, after(fn[p]), ctor + 0x26d, mem)
    check([mem['rsp', 0x28 + n] for n in range(88)] == expected, 'temporary ArcInner')
    run(fn, ctor + 0x26d, 'mov edi, 0x58')
    check(fn[ctor + 0x272].mnemonic == 'call', 'allocator')
    run(fn, ctor + 0x278, 'test rax, rax', f'je {ctor + 0x533:#x}')
    copies(fn, ctor + 0x281, ctor + 0x2b6, mem)
    check([mem['rax', n] for n in range(88)] == expected, 'heap ArcInner')
    run(fn, ctor + 0x533, 'mov edi, 8', 'mov esi, 0x58')
    check(landing(img, ctor, fn[ctor + 0x53d]) == f'{ctor + 0x545:#x}/0', 'allocation failure unwind')
    run(fn, ctor + 0x545, 'mov r14, rax', 'lea rdi, [rsp + 0x28]', f'call {arc:#x}')
    check(landing(img, ctor, fn[ctor + 0x54d]) == f'{ctor + 0x554:#x}/1', 'nested unwind')
    run(fn, ctor + 0x55a, 'mov r14, rax', 'mov rsi, qword ptr [rbx]', 'test rsi, rsi',
        f'je {ctor + 0x571:#x}', 'mov rdi, qword ptr [rbx + 8]', 'xor edx, edx')


def registry(img):
    strict, release, fallback = [code(img, a) for a in (STRICT, DROP, FALLBACK)]
    check([extent(img, a) for a in (STRICT, DROP, FALLBACK)] == [442, 347, 895], 'registration FDEs')
    check(img.read(0x440f12, 6) == KEY, 'joined key')
    for fn, lock, key, tree, call, callee in (
            (strict, 0x1560e54, 0x1560ea4, 0x1560ebb, 0x1560ec7, 0x153a130),
            (fallback, 0x1560ad9, 0x1560b34, 0x1560b4b, 0x1560b5a, 0x153a130),
            (fallback, 0x1560bc9, 0x1560c0a, 0x1560c21, 0x1560c2d, 0x153a130),
            (release, 0x1570c47, 0x1570c2c, 0x1570c51, 0x1570c60, 0x153aa70)):
        check(fn[lock].mnemonic == 'lock cmpxchg' and fn[lock].operands[0].size == 1 and
              rip(fn[lock]) == 0x64ffe60, 'same byte lock')
        check(fn[key].mnemonic == fn[tree].mnemonic == 'lea' and reg(fn[key]) == 'rsi' and
              reg(fn[tree]) == 'rdi' and rip(fn[key]) == 0x440f12 and rip(fn[tree]) == 0x64ffe68,
              'same format and same tree')
        check(fn[call].mnemonic == 'call' and target(fn[call]) == callee, 'tree operation')
    run(strict, 0x1560e3e, 'mov r14, rdx', 'mov r15, rsi', 'mov rbx, rdi',
        'mov qword ptr [rsp], rcx', 'mov qword ptr [rsp + 8], r8')
    run(strict, 0x1560ecc, 'test al, al', 'jne 0x1560f0a')
    check(rip(strict[0x1560f0a]) == 0x64ffe60 and target(strict[0x1560f11]) == 0x1569a40,
          'duplicate unlock')
    run(strict, 0x1560f83, 'mov qword ptr [rbx + 0x18], r15', 'mov qword ptr [rbx + 0x20], r14',
        'mov qword ptr [rbx], r12', 'mov qword ptr [rbx + 8], r13',
        'mov qword ptr [rbx + 0x10], r12', 'mov byte ptr [rbx + 0x28], 0')
    run(release, 0x1570bf5, 'movups xmm0, xmmword ptr [rdi + 8]', 'movups xmm1, xmmword ptr [rdi + 0x18]',
        'movups xmmword ptr [rsp + 0x40], xmm1', 'movups xmmword ptr [rsp + 0x50], xmm0')
    run(release, 0x1570c76, 'test cl, cl', 'je 0x1570cc0')
    for fn, loc, line, pc in ((strict, 0x1560f2a, 12, 0x1560f36), (release, 0x1570cdc, 46, 0x1570ce8)):
        check(location(img, rip(fn[loc])) == record('base/src/singleton_set.rs', line, 13)
              and rip(fn[pc]) == 0x64df6b8, 'registration failure')


def target_graph(img):
    check(relative(img, 0x64e11e0) == STRICT and relative(img, 0x64e10a0) == DROP and
          relative(img, 0x64e2100) == SLOW, 'registration and ownership slots')
    registry(img)
    construction(img, CTOR, STRICT, ARC)
    # The input tree loop supplies a pointer to the last strong Arc, not its pointee.
    tree = code(img, 0x2433df0)
    check(reg(tree[0x2433e13]) == 'r15' and rip(tree[0x2433e13]) == 0x64e2100, 'last-owner slot')
    run(tree, 0x2433e45, 'mov rcx, qword ptr [rsp + 0x18]', 'mov rdx, qword ptr [rax + rcx*8 + 8]',
        'lock dec qword ptr [rdx]', 'jne 0x2433e30', 'lea rdi, [rax + rcx*8]', 'add rdi, 8', 'call r15')
    slow = code(img, SLOW)
    run(slow, SLOW + 9, 'mov rbx, qword ptr [rdi]')
    check([rip(slow[SLOW + k]) for k in (12, 124, 143, 150, 157, 174)] ==
          [STATE, BASE, STATE, VTABLE, LOC, SLOT], 'ordinary last-strong release forces same receiver')
    run(slow, SLOW + 0x2b, 'lea r15, [rbx + 0x28]', 'mov rdi, r15')
    check(rip(slow[SLOW + 0x32]) == 0x64e10a0 and
          landing(img, SLOW, slow[SLOW + 0xae]) == f'{SLOW + 0xb9:#x}/0', 'ordinary release')
    run(slow, SLOW + 0xd1, 'lea rdi, [rbx + 0x28]', f'call {GLUE2:#x}')
    check(landing(img, SLOW, slow[SLOW + 0xd5]) == f'{SLOW + 0xdc:#x}/1', 'nested release')
    for k in (0x52, 0xff):
        run(slow, SLOW + k, 'lock dec qword ptr [rbx + 8]')
    for glue in (GLUE1, GLUE2):
        check(rip(code(img, glue)[glue + 7]) == 0x64e10a0, 'cleanup slot')


def linked_registry(img, names, ctor, arc):
    """Do not equate Mutex or the registration helper bodies with the #115 implementations."""
    static = only(a for n, (a, z) in names.items() if 'registration5NAMES' in n and z == 32)
    check(not any('owned_db_home8registry' in n for n in names), 'private directory map still present')
    strict = only(a for n, (a, z) in names.items() if 'registration12Registration6strict' in n)
    drop = only(a for n, (a, z) in names.items() if 'registration..Registration$u20$as' in n)
    construction(img, ctor, strict, arc)
    for addr, load, lock, key, tree, call, register, operation in (
            (strict, 0x20, 0x2e, 0x91, 0xa8, 0xb2, 'r12', '6insert'),
            (drop, 0x57, 0x65, 0x42, 0x86, 0x90, 'r15', '6remove')):
        fn = code(img, addr)
        check(relative(img, rip(fn[addr + load])) == static and reg(fn[addr + load]) == register, 'NAMES')
        check(text(fn[addr + lock]).startswith('lock cmpxchg dword ptr [' + register + '],'), 'std lock')
        check(img.read(rip(fn[addr + key]), 6) == KEY, 'linked joined key')
        run(fn, addr + tree, f'lea rdi, [{register} + 8]')
        dest = target(fn[addr + call])
        check(any(operation in n and 'BTreeMap' in n and a == dest for n, (a, _) in names.items()),
              'linked BTreeMap operation')
    return strict, drop, static
