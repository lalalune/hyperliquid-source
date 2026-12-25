"""MIT. Static path checks for first and subsequent in-leaf returns."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    nav = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tree-navigation/replay.py'))
va = nav['va']
raw, target = bytes(nav['raw']), nav['body']
print('RE-010 #115', nav['base']['digest'], nav['name'], hex(va), hex(nav['ends'][va]))
for buf in (raw, target):
    print(nav['base']['sha'](buf), buf.hex())


def path(buf, linked, emit=False):
    rows = {i.address: i for i in nav['decoder'].disasm(buf, va)}
    sites = set()
    pc = va

    def seq(s):
        nonlocal pc
        for op in s.split('|'):
            i = rows[pc]
            actual = (i.mnemonic+' '+i.op_str).strip()
            assert actual == op, (hex(pc), actual, op)
            if emit:
                print(hex(pc), i.bytes.hex(), actual)
            sites.add(pc-va+i.size-1)
            pc += i.size

    empty, first, started, tail, chunks, ready, select, ascend, leaf, store, ret = (
        (0x789,0x81b,0x718,0x9d7,0x860,0x89e,0x730,0x8c4,0x928,0x981,0x99d)
        if linked else
        (0x829,0x718,0x7af,0x9b0,0x760,0x79e,0x7c7,0x897,0x8f8,0x951,0xa44))
    base = va-0x6e0
    seq('push rbp|push r15|push r14|push r13|push r12|push rbx|push rax|mov r13, rdi')
    seq(f'mov rax, qword ptr [rsi + 0x40]|test rax, rax|je {base+empty:#x}')
    seq('dec rax|mov qword ptr [rsi + 0x40], rax|cmp dword ptr [rsi], 1|jne 0x244ba7b')
    seq('mov rdi, qword ptr [rsi + 8]|test rdi, rdi')
    seq(f'je {base+first:#x}' if linked else f'jne {base+started:#x}')
    assert pc == base+(started if linked else first)
    pc = base+first
    seq('lea rax, [rsi + 0x10]|mov rdi, qword ptr [rsi + 0x10]|mov rcx, qword ptr [rsi + 0x18]')
    seq(f'test rcx, rcx|je {base+ready:#x}|mov rdx, rcx|and rdx, 7|je {base+tail:#x}')
    seq('xor r8d, r8d|nop dword ptr [rax]')
    assert pc == base+chunks-32
    seq(f'mov rdi, qword ptr [rdi + 0x9b0]|inc r8|cmp rdx, r8|jne {pc:#x}')
    seq(f'mov rdx, rcx|sub rdx, r8|cmp rcx, 8|jb {base+ready:#x}|nop dword ptr [rax + rax]')
    assert pc == base+chunks
    seq('mov rcx, qword ptr [rdi + 0x9b0]')
    for _ in range(6):
        seq('mov rcx, qword ptr [rcx + 0x9b0]')
    seq(f'mov rdi, qword ptr [rcx + 0x9b0]|add rdx, -8|jne {base+chunks:#x}')
    assert pc == base+ready
    seq('mov qword ptr [rsi], 1|mov qword ptr [rsi + 8], rdi|xorps xmm0, xmm0|movups xmmword ptr [rax], xmm0')
    if linked:
        seq('xor r14d, r14d|xor eax, eax|movzx ecx, word ptr [rdi + 0x9aa]|cmp r14, rcx')
        seq(f'jb {base+select:#x}')
        assert pc == base+ascend
    else:
        assert pc == base+started
    pc = base+tail
    seq(f'mov rdx, rcx|cmp rcx, 8|jae {base+chunks:#x}|jmp {base+ready:#x}')
    pc = base+started
    seq('mov rax, qword ptr [rsi + 0x10]|mov r14, qword ptr [rsi + 0x18]')
    seq(f'movzx ecx, word ptr [rdi + 0x9aa]|cmp r14, rcx|jae {base+ascend:#x}')
    assert pc == base+select
    seq(f'mov r12, rax|mov r15, rdi|test r12, r12|je {base+leaf:#x}')
    pc = base+leaf
    seq(f'lea rdx, [r14 + 1]|mov rax, r15|jmp {base+store:#x}')
    pc = base+store
    seq('mov qword ptr [r13], r15|mov qword ptr [r13 + 8], r12|mov qword ptr [r13 + 0x10], r14')
    seq('mov qword ptr [rsi + 8], rax|mov qword ptr [rsi + 0x10], 0|mov qword ptr [rsi + 0x18], rdx')
    if not linked:
        seq(f'jmp {base+ret:#x}')
        pc = base+ret
    assert pc == base+ret
    seq('add rsp, 8|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|ret')
    return sites


for buf, linked in [(raw, False), (target, True)]:
    sites = path(buf, linked, True)
    for off in sorted(sites):
        bad = bytearray(buf)
        bad[off] ^= 1
        try:
            path(bytes(bad), linked)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(off)
    print('rejected', len(sites), sorted(sites))

# Full instruction boundaries. Exclude the prior terminal entry and return.
print("height JE mismatch",raw[0x47:0x49].hex(),target[0x14a:0x14c].hex())
total = 0
for a,b,n in [(0x6fb,0x6fb,23),(0x718,0x81b,15),(0x740,0x840,111),
              (0x7af,0x718,18),(0x7c7,0x730,9),(0x8f8,0x928,9),(0x951,0x981,28)]:
    x,y = a-0x6e0,b-0x6e0
    assert not any(x <= r[0] < x+n for r in nav['refs'])
    assert raw[x:x+n] == target[y:y+n], (hex(a),hex(b),n)
    print(hex(x),hex(va+y),n,raw[x:x+n].hex())
    total += n
print('raw equal across selected spans',total)
