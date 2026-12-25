"""Debug path from both Registration operations to the concrete mutex and atomic width."""
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def trace(unique, at, body, got, references, strict, release):
    mutex = 'lock_api::mutex::Mutex<R,T>::'
    raw = '<parking_lot::raw_mutex::RawMutex as lock_api::mutex::RawMutex>::'
    guard = '<lock_api::mutex::MutexGuard<R,T> as core::ops::'
    drop = guard + 'drop::Drop>::drop'
    deref = guard + 'deref::DerefMut>::deref_mut'
    glue = ('core::ptr::drop_in_place<lock_api::mutex::MutexGuard<'
            'parking_lot::raw_mutex::RawMutex,alloc::collections::btree::set::'
            'BTreeSet<alloc::string::String>>>')

    def code(name):
        a, n, _ = unique(name)
        return body(a, n)

    def targets(insns):
        for index, op in enumerate(insns):
            if op.mnemonic != 'call':
                continue
            arg, = op.operands
            if arg.type == X86_OP_IMM:
                dest = arg.imm
            elif arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP:
                dest = got(op)
            else:
                require(arg.type == X86_OP_REG and index, 'indirect call')
                load = insns[index - 1]
                require(load.mnemonic == 'mov' and load.operands[0].reg == arg.reg,
                        'indirect call register')
                dest = got(load)
            yield index, dest

    def sequence(insns, expected):
        text = [f'{i.mnemonic} {i.op_str}'.strip() for i in insns]
        require(text == expected, f'instruction mismatch {text}')

    for operation in (strict, release):
        references(operation, deref, 1)
        references(operation, glue, 3)
    references(glue, drop, 1)
    sequence(code(deref), ['mov rax, qword ptr [rdi]', 'add rax, 8', 'ret'])

    acquire = code(mutex + 'lock')
    construct = mutex + 'make_guard_unchecked'
    require(list(targets(acquire)) == [(2, unique(raw + 'lock')[0]),
                                      (4, unique(construct)[0])], 'lock and guard')
    sequence(acquire[:2], ['push rax', 'mov qword ptr [rsp], rdi'])
    sequence(acquire[3:4], ['mov rdi, qword ptr [rsp]'])
    sequence(code(construct), ['mov rax, rdi', 'ret'])
    release_guard = code(drop)
    sequence(release_guard[:2], ['push rax', 'mov rdi, qword ptr [rdi]'])
    require(list(targets(release_guard)) == [(2, unique(raw + 'unlock')[0])],
            'guard drop to raw unlock')

    # Monomorphizations of the atomic helpers share names across widths.
    # Follow each actual call before checking its operand size.
    for method, suffix, prefix in (
        ('lock', '_weak', ['xor r8d, r8d', 'mov edx, 1', 'mov ecx, 2', 'mov esi, r8d']),
        ('unlock', '', ['mov ecx, 1', 'xor r8d, r8d', 'mov esi, ecx', 'mov edx, r8d']),
    ):
        insns = code(raw + method)
        calls = list(targets(insns))
        slow = unique('parking_lot::raw_mutex::RawMutex::' + method + '_slow')[0]
        require([a for _, a in calls].count(slow) == 1, method + ' slow path')
        wrapper = 'core::sync::atomic::AtomicU8::compare_exchange' + suffix
        (index, addr, length), = [(i, a, n) for i, a in calls for name, n in at[a]
                                  if name == wrapper]
        sequence(insns[index - len(prefix):index], prefix)
        (_, primitive), = targets(body(addr, length))
        primitive_name = 'core::sync::atomic::atomic_compare_exchange' + suffix
        size, = [n for name, n in at[primitive] if name == primitive_name]
        cas = [i for i in body(primitive, size) if i.mnemonic == 'lock cmpxchg']
        require(cas and all(i.operands[0].type == X86_OP_MEM and i.operands[0].size == 1
                            for i in cas), 'atomic operation width')
        print(f'PASS {method} through {wrapper} at {addr:#x}, {len(cas)} byte CAS sites, '
              f'slow entry {slow:#x}')
    print('PASS one-byte mutex, BTreeSet at +8, shared directory registry')
