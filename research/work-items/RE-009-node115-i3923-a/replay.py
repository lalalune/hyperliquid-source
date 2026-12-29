"""Static x86 short-sort interpreter and daily archive branch comparison."""
from pathlib import Path
from hashlib import sha256
import os
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__ or sha256(target.read_bytes()).hexdigest() != digest:
    raise RuntimeError('requires assertions and Linux #115')
print('node115', digest)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with target.open('rb') as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    index = Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()
    for a, end in [(0x38c40f0, 0x38c51ee), (0x4373cf0, 0x4373da2),
                   (0x4d98c40, 0x4d98f80)]:
        assert any(line.startswith(f'{a:#x}\t{end:#x}\t{end-a}\t.text\t') for line in index)
        f.seek(text['sh_offset'] + a - text['sh_addr'])
        for i in md.disasm(f.read(end-a), a):
            code[i.address] = i
        assert i.address + i.size == end
    call = code[0x4d98cab]
    slot = call.address + call.size + call.operands[0].mem.disp
    assert call.mnemonic == 'call' and slot == 0x64e9540
    rela = elf.get_section_by_name('.rela.dyn').data()
    assert struct.pack('<QQq', slot, 8, 0x38c40f0) in rela

def bind(pc, expected):
    i = code[pc]
    assert i.mnemonic + ' ' + i.op_str == expected, (hex(pc), i.op_str)

for pc, expected in {
    0x38c431d:'cmp rbp, 2', 0x38c4321:'jae 0x38c4ed0',
    0x38c4ed0:'cmp rbp, 0x15', 0x38c4ed4:'jae 0x38c4fb4',
    0x38c4edd:'mov edx, 1', 0x38c4ee8:'call 0x4373cf0',
    0x38c4eed:'jmp 0x38c4327', 0x38c4361:'call 0x3d71420',
    0x38c438a:'mov rdx, qword ptr [rdx + 0x18]',
    0x38c4393:'mov rax, qword ptr [rax + 0x18]',
    0x38c4792:'lea r15, [rbx*8]', 0x38c4819:'call 0x37c0160',
    0x38c481e:'movups xmm0, xmmword ptr [rsp + 0x58]',
    0x38c4823:'movaps xmmword ptr [rsp + 0xb0], xmm0',
    0x38c482b:'mov rax, qword ptr [rsp + 0x68]',
    0x38c4830:'mov qword ptr [rsp + 0xc0], rax',
    0x38c4a51:'mov qword ptr [rax + 8], r13',
    0x38c4a55:'movabs rcx, 0x8000000000000000',
    0x38c4a5f:'mov qword ptr [rax], rcx',
    0x38c4d80:'cmp r15, rbx', 0x38c4d89:'add rbx, 8',
    0x38c4d8d:'call 0x4468b70', 0x38c4d92:'jmp 0x38c4d80',
    0x38c4dab:'mov rax, qword ptr [rsp + 0xc0]',
    0x38c4db8:'mov qword ptr [rcx + 0x10], rax',
    0x38c4dbc:'movaps xmm0, xmmword ptr [rsp + 0xb0]',
    0x38c4dc4:'movups xmmword ptr [rcx], xmm0',
    0x4d98cb8:'jno 0x4d98df6', 0x4d98e40:'add r12, 0x18',
}.items():
    bind(pc, expected)
for base in (0x38c4606, 0x38c4739):
    bind(base, 'mov qword ptr [rax], 0')
    bind(base+7, 'mov qword ptr [rax + 8], 8')
    bind(base+15, 'mov qword ptr [rax + 0x10], 0')

def sort_rows(rows):
    # Three opaque words per String, then height. No real addresses.
    mem = bytearray(2048)
    regs = {'rdi':128, 'rsi':len(rows), 'rdx':1, 'rsp':2008}
    for k, h in enumerate(rows):
        struct.pack_into('<4Q', mem, 128+32*k, k, k+50, k+100, h)

    def addr(op):
        m = op.mem
        return regs[i.reg_name(m.base)] + (regs[i.reg_name(m.index)]*m.scale if m.index else 0) + m.disp

    def read(op):
        if op.type == cs.CS_OP_REG:
            return regs[i.reg_name(op.reg)]
        if op.type == cs.CS_OP_IMM:
            return op.imm
        a = addr(op)
        assert 0 <= a <= len(mem)-op.size
        return int.from_bytes(mem[a:a+op.size], 'little')

    pc = 0x4373cf0
    for _ in range(6000):
        i = code[pc]
        pc += i.size
        op, args = i.mnemonic, i.operands
        if op == 'ret':
            break
        if op == 'nop':
            continue
        if op == 'jmp' or op in ('jae','je','jb','jne'):
            if op == 'jmp' or {'jae':x>=y, 'je':x==y, 'jb':x<y, 'jne':x!=y}[op]:
                pc = args[0].imm
            continue
        dst, src = args
        if op == 'cmp':
            x, y = read(dst), read(src)
            continue
        val = addr(src) if op == 'lea' else read(src)
        if op == 'shl':
            val = read(dst) << val
        elif op == 'add':
            val += read(dst)
        else:
            assert op in ('lea','mov','movups','movaps')
        if dst.type == cs.CS_OP_REG:
            regs[i.reg_name(dst.reg)] = val
        else:
            a = addr(dst)
            assert 0 <= a <= len(mem)-dst.size
            mem[a:a+dst.size] = val.to_bytes(dst.size, 'little')
    else:
        raise AssertionError('sort did not return')
    result = []
    for j in range(len(rows)):
        k, b, c, h = struct.unpack_from('<4Q', mem, 128+32*j)
        assert (b,c,h) == (k+50,k+100,rows[k])
        result.append((k,h))
    return result

def edge(pc, zero):
    i = code[pc]
    assert i.mnemonic in ('je','jne')
    return i.operands[0].imm if zero == (i.mnemonic == 'je') else pc+i.size

def expected(mode, names, rows):
    # Project selected branch edges. Summarize calls, logging and drops.
    if len(rows) >= code[0x38c4ed0].operands[1].imm:
        return 'large'
    ordered = sort_rows(rows) if len(rows) >= 2 else list(enumerate(rows))
    chosen = [(k,str(h)) for k,h in ordered if str(h) in names]
    if edge(0x38c4379, not chosen) == 0x38c4622:
        return 'ok='
    trace = [f'range={chosen[0][1]}-{chosen[-1][1]}']
    if edge(0x38c44bd, mode != 'existing') == 0x38c44c3:
        return ' '.join(trace+['ok='])
    members = ','.join(h for k,h in chosen)
    trace.append('tar='+members)
    if edge(0x38c4a3e, mode != 'fail') == 0x38c4a44:
        return ' '.join(trace+['command-error'])
    trace.append('prepare')
    if edge(0x38c4ce7, mode != 'race') == 0x38c4ce9:
        trace.append('remove')
    elif edge(0x38c4d2c, mode == 'missing') == 0x38c4d2e:
        trace.append('promote')
    offset = 0
    while edge(0x38c4d83, offset == 8*len(chosen)) != 0x38c4d94:
        trace.append(f'd{chosen[offset//8][0]}/TAR_COMPLETE')
        offset += code[0x38c4d89].operands[1].imm
    return ' '.join(trace+['ok='+members])

top = 2**64-1
cases = [('empty', [], []), ('corrupt', ['01','1/','+1','1 ','18446744073709551616'], [1,top]),
         ('single',['0'],[0]), ('twenty', list(map(str,range(20))), list(reversed(range(20)))),
         ('twenty-one',['0'],[0]*21)]
for mode in ('existing','fail','missing','race','directory','normal'):
    cases.append((mode, ['0','7',str(top),'03'], [top,7,0,3,7]))
cases.append(('ties',['1','2','3'],[1,3,2,1,3,2]))
lines = [f"{m}|{','.join(ns)}|{','.join(map(str,r))}" for m,ns,r in cases]
with tempfile.TemporaryDirectory(dir='work') as temp:
    run = subprocess.run(['cargo','+1.95.0','run','--locked','--offline','-q','-j2',
                          '--manifest-path',str(packet/'Cargo.toml'),'--',temp],
                         env=dict(os.environ,CARGO_TARGET_DIR=str(Path('work/i3923-build').resolve())),
                         input='\n'.join(lines)+'\n', text=True, stdout=subprocess.PIPE, check=True)
for case, output in zip(cases, run.stdout.splitlines(), strict=True):
    oracle = expected(*case)
    print(case[0], output)
    assert output == oracle, oracle
print(len(cases), 'matched')

# Negative controls on the comparison, without changing target bytes.
# Zero a synthetic height. The order of row identities must change.
original = [top, 7, 0, 3, 7]
changed = original.copy()
changed[0] = 0
before, after = ([k for k,h in sort_rows(v)] for v in (original, changed))
assert before != after
print('height corruption detected', before, '->', after)
for case, output in zip(cases, run.stdout.splitlines(), strict=True):
    if case[0] == 'missing':
        assert output.split('ok=')[0]+'ok=' != expected(*case)
        print('empty return after missing stage rejected')
    if case[0] == 'ties':
        swapped = output.replace('d0/TAR_COMPLETE d3/TAR_COMPLETE','d3/TAR_COMPLETE d0/TAR_COMPLETE')
        assert swapped != expected(*case)
        print('swapped equal-height markers rejected')
