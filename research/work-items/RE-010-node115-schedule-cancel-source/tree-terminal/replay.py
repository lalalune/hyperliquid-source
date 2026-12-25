"""Compare terminal paths of dying_next at distinct basic block offsets."""
import contextlib
import io
import itertools
import runpy
import struct
from pathlib import Path

packet = Path(__file__).parent
with contextlib.redirect_stdout(io.StringIO()):
    nav = runpy.run_path(str(packet.parent/'tree-navigation/replay.py'))
va = nav['va']
raw, placed, target = (bytes(nav[k]) for k in ('raw', 'placed', 'body'))
print('Linux x86-64 #115', nav['base']['digest'], nav['base']['sha'](nav['base']['expected']))
print(nav['name'], hex(va), hex(nav['ends'][va]), nav['refs'])
for buf in (raw, placed, target):
    print(nav['base']['sha'](buf), buf.hex())


def terminal(buf, linked, emit=False):
    rows = {i.address: i for i in nav['decoder'].disasm(buf, va)}
    pc = va
    checked = []
    # Addresses use ELF coordinates for both layouts after placement.
    def take(op):
        nonlocal pc
        i = rows[pc]
        actual = (i.mnemonic+' '+i.op_str).strip()
        assert actual == op, (hex(pc), actual, op)
        if emit:
            print(hex(pc), i.bytes.hex(), actual)
        checked.append(pc-va+i.size-1)
        pc += i.size

    def seq(ops):
        for op in ops.split('|'):
            take(op)

    def slot(prefix, size):
        take(f'{prefix} qword ptr [rip + {nav["alloc"]-pc-size:#x}]')

    empty, clear, final, loop, epilogue = (
        (0x244b789, 0x244b80e, 0x244b7f2, 0x244b7d0, 0x244b99d)
        if linked else (0x244b829, 0x244ba3c, 0x244ba20, 0x244b870, 0x244ba44))
    seq('push rbp|push r15|push r14|push r13|push r12|push rbx|push rax|mov r13, rdi')
    seq('mov rax, qword ptr [rsi + 0x40]|test rax, rax')
    take(f'je {empty:#x}')
    pc = empty
    node, height, index = ('rcx', 'r14', 'rax') if linked else ('rdi', 'rax', 'rcx')
    take('mov rdx, qword ptr [rsi]')
    take(f'mov {node}, qword ptr [rsi + 8]')
    take(f'mov {height}, qword ptr [rsi + 0x10]')
    take(f'mov {index}, qword ptr [rsi + 0x18]')
    seq('mov qword ptr [rsi], 0|cmp rdx, 1')
    take(f'jne {clear:#x}')
    take(f'test {node}, {node}')
    take('je 0x244b9ac' if linked else 'je 0x244b972')
    take(f'mov r15, {height}')
    if linked:
        take('mov r14, rcx')
    read = pc
    seq('mov rax, qword ptr [r14]|test rax, rax' if linked else
        'mov rax, qword ptr [rdi]|test rax, rax')
    take(f'je {final if linked else final-3:#x}')
    take('mov r12d, 0x9b0')
    slot('mov rbx,', 7)
    seq('mov rdi, r14|nop dword ptr [rax]' if linked else 'nop')
    assert pc == loop
    seq('mov r14, rax|test r15, r15|lea r15, [r15 + 1]|mov esi, 0xa10')
    seq('cmove rsi, r12|xor edx, edx|call rbx|mov rax, qword ptr [r14]')
    seq('mov rdi, r14|test rax, rax')
    take(f'jne {loop:#x}')
    if not linked:
        take(f'jmp {final:#x}')
    else:
        assert pc == final

    # Present, unstarted cursor at height zero (retained empty leaf).
    pc = 0x244b9ac if linked else 0x244b972
    take(f'test {index}, {index}')
    take('je 0x244b9e9' if linked else 'je 0x244b9ab')
    pc = 0x244b9e9 if linked else 0x244b9ab
    take('xor r15d, r15d')
    if linked:
        take(f'jmp {read:#x}')
    else:
        take('jmp 0x244ba0e')
        pc = 0x244ba0e
        seq('mov rdi, rax|mov rax, qword ptr [rdi]|test rax, rax|jne 0x244b861|mov r14, rdi')
        assert pc == final
    pc = final
    seq('test r15, r15|mov eax, 0x9b0|mov esi, 0xa10|cmove rsi, rax')
    seq('mov rdi, r14|xor edx, edx')
    slot('call', 6)
    assert pc == clear
    take('mov qword ptr [r13], 0')
    if linked:
        take(f'jmp {epilogue:#x}')
    else:
        assert pc == epilogue
    pc = epilogue
    seq('add rsp, 8|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
    return checked


for buf, linked in [(placed, False), (target, True)]:
    sites = terminal(buf, linked, True)
    for off in sites:
        bad = bytearray(buf)
        bad[off] ^= 1
        try:
            terminal(bytes(bad), linked)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(off)
    print('rejected', len(sites), sites)

# Contiguous, disjoint correspondences. Report RIP field differences without masking.
for a, b, n in [(0x244b6e0, 0x244b6e0, 21), (0x244b870, 0x244b7d0, 34),
                (0x244ba20, 0x244b7f2, 36), (0x244ba44, 0x244b99d, 15)]:
    x, y = a-va, b-va
    diff = [k for k in range(n) if placed[x+k] != target[y+k]]
    print(hex(a), hex(b), n, 'placed mismatches', diff)
    block = bytearray(raw[x:x+n])
    assert diff == ([24, 25] if a == 0x244ba20 else [])
    if diff:
        assert (x+24, 9, -4, 'sdallocx') in nav['refs']
        assert block[24:28] == bytes(4)
        struct.pack_into('<i', block, 24, nav['alloc']-4-(b+24))
        wrong = block.copy()
        struct.pack_into('<i', wrong, 24, nav['alloc']+8-4-(b+24))
        assert wrong != target[y:y+n]
    assert block == target[y:y+n]
    print('raw equal', sum(raw[x+k] == target[y+k] for k in range(n)),
          'block placement equal', n, block.hex())

# Project the checked CMOV decisions over the observed number of parent links.
lines = (packet/'observed.txt').read_text().splitlines()
cases = itertools.product([0,1,2,11,12,13,77,78,88,89,100,512,1024,4096], ['false','true'])
for line, (n, order) in zip(lines, cases, strict=True):
    count, direction, *sizes = line.split()
    assert (int(count), direction) == (n, order)
    if not n:
        expected = [] if order == 'false' else [2480]
    else:
        assert sizes
        expected = [2480]+[2576]*(len(sizes)-1)
    assert list(map(int, sizes)) == expected
print('terminal size sequences', len(lines))
