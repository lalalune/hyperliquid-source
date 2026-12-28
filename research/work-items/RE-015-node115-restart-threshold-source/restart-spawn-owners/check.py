from pathlib import Path
import sys
import capstone as cs

assert __debug__
print('capstone', cs.__version__)
b = Path(sys.argv[1]).read_bytes()
w = Path(sys.argv[2])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slots = {}
for line in (w/'slots').read_text(encoding="utf-8").splitlines():
    addr, _, kind, value, *_ = line.split()
    if kind == 'R_X86_64_RELATIVE':
        slots[int(addr, 16)] = int(value, 16)
    else:
        assert int(addr, 16) == 0x64df508 and 'memcpy@GLIBC_2.14' in line
        slots[0x64df508] = 'memcpy'


def decode(start, end):
    return {i.address: i for i in md.disasm(b[start-4096:end-4096], start)}


ins = decode(0x2b3c9d0, 0x2b3cb70) | decode(0x2ac01a2, 0x2ac01c1)
for pc, dst in [(0x2b3c9f1, 0x5cf2b50), (0x2b3ca0c, 0x64fee40),
                (0x2b3cb54, 'memcpy'), (0x2b3cb6a, 0x5cf5100)]:
    i = ins[pc]
    assert slots[pc+i.size+i.operands[-1].mem.disp] == dst


def check(code, rows):
    block = list(md.disasm(code, 0x2b3ca20))
    assert [(i.mnemonic, i.op_str) for i in block[:5]] == [
        ('mov', 'ecx, 1'), ('lock xadd', 'qword ptr [rax], rcx'),
        ('test', 'rcx, rcx'), ('je', '0x2b3ca20'), ('mov', 'edx, r13d')]
    assert [i.mnemonic for i in block[5:16]] == [
        'shl', 'mov', 'test', 'je', 'or', 'mov', 'lock inc', 'jle',
        'lock inc', 'jg', 'ud2']
    assert block[8].op_str == block[14].op_str == '0x2b3ca5c'
    assert block[12].op_str == '0x2b3ca5a'
    assert block[11].op_str == block[13].op_str == 'qword ptr [rax]'
    for tag in (0, 1):
        shift = tag << block[5].operands[1].imm
        ptr = shift + block[6].operands[1].mem.disp
        meta = (shift | block[9].operands[1].imm) + block[10].operands[1].mem.disp
        assert (ptr, meta) == (528+16*tag, 536+16*tag)
    stores = {i.operands[0].mem.disp-128: i.op_str.split(', ')[1]
              for i in block if i.mnemonic == 'mov' and 'ptr [rsp' in i.op_str.split(',')[0]}
    for off, value in [(32,'rax'), (40,'rdx'), (48,'rcx'), (56,'0'),
                       (112,'0'), (128,'rax'), (136,'rdx')]:
        assert stores.get(off) == value
    header = int(stores[0], 0)
    assert header == ins[0x2ac01ae].operands[1].imm
    detached = ins[0x2ac01a9].operands[1].imm
    assert ins[0x2ac01b3].mnemonic == 'lock cmpxchg'
    inc = sum(i.mnemonic == 'lock inc' for i in block)
    expected = []
    for seed in (0, 1, 2**64-2, 2**64-1):
        for present in (0, 1):
            next_id = seed
            for _ in range(2):
                issued = next_id or 1
                next_id = (issued + 1) % 2**64
                expected.append([seed, present, issued, next_id, header,
                                 1+inc*present, detached, 1])
    assert rows == expected


code = b[0x2b3ba20:0x2b3bb11]
rows = [list(map(int, line.split())) for line in (w/'dev.log').read_text(encoding="utf-8").splitlines()]
check(code, rows)
print('16/16 spawn and detach traces')
for pc in (0x2b3ca2d, 0x2b3ca35, 0x2b3ca54, 0x2b3cb09, None):
    bad = bytearray(code)
    trace = [r[:] for r in rows]
    if pc:
        bad[pc-0x2b3ca20+ins[pc].size-1] ^= 1
    else:
        trace[-1][2] = 0
    try:
        check(bad, trace)
    except AssertionError:
        print('rejected', hex(pc) if pc else 'zero issued ID')
    else:
        raise AssertionError('missed corruption')
