"""#115-specific instruction and exception evidence for one LazyLock transition."""
import struct

from elf_records import location
from machine import (BASE, INIT, LOC, MUT, ONCE, SHIM, SLOT, STATE, VTABLE, X86_OP_IMM, after, check, code,
                     extent, landing, lsda, predecessors, relative, rip, target, text)

POISON = 0x5c9d1a0
RUST = '/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/'


def run(fn, at, *expect):
    """Check a contiguous instruction sequence, including branch destinations."""
    for want in expect:
        i = fn[at]
        check(text(i) == want, f'{at:#x}: expected {want}, saw {text(i)}')
        at = after(i)
    return at


def record(file, line, column):
    return dict(file=file, line=line, column=column)


def binding(img):
    check(relative(img, BASE) == INIT and img.read(STATE, 4) == struct.pack('<I', 3), 'initial state')
    check(relative(img, SLOT) == ONCE, 'Once callee')
    check(struct.unpack('<QQQ', img.read(VTABLE, 24)) == (0, 8, 8), 'vtable header')
    check([relative(img, VTABLE + k) for k in (24, 32)] == [SHIM, MUT], 'Once vtable')
    check(location(img, LOC) == record(RUST + 'once.rs', 219, 20), 'Once location')
    check(relative(img, 0x64df830) == 0x1680c10 and relative(img, 0x64dffd0) == POISON, 'panic slots')
    check(location(img, 0x63fe330) == record(RUST + 'once.rs', 219, 49), 'empty Option location')
    for addr, n in ((ONCE, 540), (MUT, 78), (SHIM, 78), (INIT, 2364), (POISON, 29)):
        check(extent(img, addr) == n, 'FDE extent')


def once(img):
    fn = code(img, ONCE)
    run(fn, 0x5c87d61, 'mov qword ptr [rbp - 0x50], rcx', 'mov qword ptr [rbp - 0x48], rdx',
        'mov rbx, rdi', 'mov eax, dword ptr [rdi]', 'lea r13, [rbp - 0x38]', 'test esi, esi', 'je 0x5c87e79')
    check(img.dynamic[rip(fn[0x5c87d7a])] == (6, 0, 'syscall') and
          img.dynamic[rip(fn[0x5c87d81])] == (6, 0, '__errno_location'), 'futex imports')
    run(fn, 0x5c87d88, 'jmp 0x5c87d9d')
    run(fn, 0x5c87d90, 'or edx, 1', 'lock cmpxchg dword ptr [rbx], edx', 'je 0x5c87e28',
        'mov ecx, eax', 'and ecx, 3', 'mov edx, eax', 'and edx, 4', 'lea esi, [rcx - 2]',
        'cmp esi, 2', 'jb 0x5c87d90', 'cmp ecx, 1', 'jne 0x5c87e6a',
        'mov r12d, eax', 'test edx, edx', 'jne 0x5c87dcf', 'or r12d, 4', 'mov eax, 1',
        'lock cmpxchg dword ptr [rbx], r12d', 'jne 0x5c87d9d', 'mov qword ptr [rbp - 0x40], 0')
    run(fn, 0x5c87de0, 'mov eax, dword ptr [rbx]', 'cmp eax, r12d', 'jne 0x5c87e21',
        'cmp byte ptr [rbp - 0x40], 0', 'mov r8d, 0', 'cmovne r8, r13', 'mov dword ptr [rsp], 0xffffffff',
        'mov edi, 0xca', 'mov rsi, rbx', 'mov edx, 0x89', 'mov ecx, r12d', 'xor r9d, r9d', 'xor eax, eax',
        'call r14', 'test rax, rax', 'jns 0x5c87e21', 'call r15', 'cmp dword ptr [rax], 4', 'je 0x5c87de0',
        'mov eax, dword ptr [rbx]', 'jmp 0x5c87d9d')
    run(fn, 0x5c87e28, 'cmp ecx, 2', 'sete dl', 'mov dword ptr [rbp - 0x40], 0',
        'mov byte ptr [rbp - 0x3c], dl', 'lea rsi, [rbp - 0x40]', 'mov rdi, qword ptr [rbp - 0x48]',
        'mov rax, qword ptr [rbp - 0x50]', 'call qword ptr [rax + 0x20]', 'mov eax, dword ptr [rbp - 0x40]')
    check(lsda(img, ONCE)[1][1] == (0x5c87e38, 0x5c87e47, 0x5c87f3c, 0) and
          landing(img, ONCE, fn[0x5c87e44]) == '0x5c87f3c/0', 'Once cleanup landing')
    run(fn, 0x5c87f3c, 'mov r14, rax', 'mov eax, 2')
    for swap, end in ((0x5c87e4a, 0x5c87e6a), (0x5c87f44, 0x5c87f64)):
        p = run(fn, swap, 'xchg dword ptr [rbx], eax', 'test al, 4', f'je {end:#x}',
                'mov edi, 0xca', 'mov rsi, rbx', 'mov edx, 0x81', 'mov ecx, 0x7fffffff', 'xor eax, eax')
        check(fn[p].mnemonic == 'call' and after(fn[p]) == end and img.dynamic[rip(fn[p])] == (6, 0, 'syscall'),
              'wake-all syscall')
    run(fn, 0x5c87f64, 'mov rdi, r14', 'call 0x63f0a50')
    check(img.plt_slot('_Unwind_Resume')[0] == 0x63f0a50, 'resume symbol')
    check([p for p, i in fn.items() if i.mnemonic == 'ret'] == [0x5c87e78], 'Once return')


def closure(img):
    fn = code(img, MUT)
    run(fn, MUT, 'push rbx', 'sub rsp, 0x20', 'mov rax, qword ptr [rdi]', 'mov rbx, qword ptr [rax]',
        'mov qword ptr [rax], 0', 'test rbx, rbx', 'je 0x155fdbb', 'cmp byte ptr [rsi + 4], 1', 'je 0x155fdc8',
        'lea rdi, [rsp + 8]', 'call qword ptr [rbx]', 'mov rax, qword ptr [rsp + 0x18]',
        'mov qword ptr [rbx + 0x10], rax', 'movups xmm0, xmmword ptr [rsp + 8]',
        'movups xmmword ptr [rbx], xmm0', 'add rsp, 0x20', 'pop rbx', 'ret')
    check([rip(fn[a]) for a in (0x155fdbb, 0x155fdc2, 0x155fdc8)] == [0x63fe330, 0x64df830, 0x64dffd0],
          'unwrap vs prior poison')
    check(lsda(img, MUT) == (None, []), 'unexpected local handler')
    panic = code(img, POISON)
    check(img.read(rip(panic[0x5c9d1a4]), 46) == b'LazyLock instance has previously been poisoned',
          'LazyLock diagnostic')
    check(location(img, rip(panic[0x5c9d1ab])) == record(RUST + 'lazy_lock.rs', 410, 5),
          'LazyLock diagnostic location')
    check(relative(img, rip(panic[0x5c9d1b7])) == 0x1680e80, 'LazyLock panic destination')


def dominates(fn, end, required):
    """Any direct normal path from function entry to end contains every required instruction."""
    pred = predecessors(fn)
    for stop in required:
        seen, todo = set(), [end]
        while todo:
            p = todo.pop()
            if p in seen or p == stop:
                continue
            seen.add(p)
            check(p != min(fn), f'{stop:#x} bypassable')
            todo.extend(pred[p])


def result(img):
    fn = code(img, INIT)
    check([p for p, i in fn.items() if i.mnemonic == 'ret'] == [0x1569645], 'callback return')
    check(not any(i.mnemonic == 'jmp' and i.operands[0].type != X86_OP_IMM for i in fn.values()), 'unexpected indirect jump')
    check([p for p, i in fn.items() if 'rsp + 0x78]' in i.op_str] ==
          [0x1568df1, 0x1569609, 0x156962f], 'output pointer spill users')
    run(fn, 0x1568df1, 'mov qword ptr [rsp + 0x78], rdi')
    run(fn, 0x15695b1, 'mov rdi, qword ptr [rsp + 8]', 'mov rsi, qword ptr [rsp + 0x10]',
        'call 0x150caf0', 'mov rbx, rdx', 'test rdx, rdx', 'jns 0x15695d8')
    run(fn, 0x15695d8, 'je 0x1569603', 'mov r15, rax', 'mov rdi, rbx')
    check(relative(img, rip(fn[0x15695e0])) == 0x6355830, 'allocation')
    run(fn, 0x15695e6, 'test rax, rax', 'je 0x156967e', 'mov r14, rax', 'mov rdi, rax',
        'mov rsi, r15', 'mov rdx, rbx')
    check(img.dynamic[rip(fn[0x15695fb])] == (6, 0, 'memcpy'), 'trimmed bytes')
    run(fn, 0x1569601, 'jmp 0x1569609', 'mov r14d, 1', 'mov rax, qword ptr [rsp + 0x78]',
        'mov qword ptr [rax], rbx', 'mov qword ptr [rax + 8], r14', 'mov qword ptr [rax + 0x10], rbx')
    run(fn, 0x156962f, 'mov rax, qword ptr [rsp + 0x78]')
    dominates(fn, 0x1569645, [0x1568df1, 0x15695bb, 0x15695c0, 0x15695d8, 0x1569609,
                             0x156960e, 0x1569611, 0x1569615, 0x156962f])
    # A concrete panic path for an already selected /cham/ argument.
    run(fn, 0x15692ca, 'cmp byte ptr [r12 + r13 - 1], 0x2f', 'je 0x1569663')
    check(img.read(rip(fn[0x1569663]), 37) == b"assertion failed: !arg.ends_with('/')", 'trailing slash')
    check(location(img, rip(fn[0x156966a])) == record('base/src/build_mode.rs', 28, 13), 'assert location')
    check(landing(img, INIT, fn[0x1569676]) == '0x15696c8/0' and
          relative(img, rip(fn[0x1569676])) == 0x1680e60, 'assert unwind')
    run(fn, 0x15696c8, 'jmp 0x15696ca', 'mov rbx, rax', 'mov r14, r12', 'mov r13, rbp',
        'test r13, r13', 'je 0x15696e6')
    run(fn, 0x15696e6, 'lea rdi, [rsp + 0xa0]', 'call 0x153e560', 'jmp 0x15696fe')
    run(fn, 0x15696fe, 'mov rsi, qword ptr [rsp]', 'test rsi, rsi', 'je 0x1569714')
    run(fn, 0x1569714, 'mov rdi, rbx', 'call 0x63f0a50')
    check(all(relative(img, rip(fn[a])) == 0x635de30 for a in (0x15696e0, 0x156970e)), 'cleanup frees')
    check(landing(img, INIT, fn[0x15696ee]) == '0x15696f5/1' and
          relative(img, rip(fn[0x15696f5])) == 0x1680cab, 'nested cleanup panic')
