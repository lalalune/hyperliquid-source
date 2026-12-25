"""MIT. Verify terminal left descent through the parent handoff."""
import contextlib
import io
from pathlib import Path
import runpy

with contextlib.redirect_stdout(io.StringIO()):
    t = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tree-terminal/replay.py'))
nav, va, raw, target = (t[k] for k in ('nav','va','raw','target'))
base = va - 0x6e0
print('RE-010 #115',nav['base']['digest'],nav['name'],hex(va),hex(nav['ends'][va]))
for buf in (raw,target):
    print(nav['base']['sha'](buf),buf.hex())


def check(buf, linked, emit=False):
    rows = {i.address-base:i for i in nav['decoder'].disasm(buf,va)}
    seen = {}
    pc = 0x9ac if linked else 0x972
    def seq(ops):
        nonlocal pc
        for op in ops.split('|'):
            i = rows[pc]
            assert op == i.mnemonic+' '+i.op_str or op == i.mnemonic == 'nop', (hex(pc),op)
            if emit:
                print(hex(i.address),i.bytes.hex(),i.mnemonic+" "+i.op_str if i.op_str else i.mnemonic)
            seen[pc] = i
            pc += i.size

    h,r,n,node,zero,multiple,loop,chunk = (
        ('rax','rcx','rdx','r14',0x9e9,0x9f1,0x9c0,0xa10) if linked else
        ('rcx','rdx','rsi','rax',0x9ab,0x9c2,0x990,0x9d0))
    seq(f'test {h}, {h}|je {base+zero:#x}|mov {r}, {h}|and {r}, 7|je {base+multiple:#x}')
    seq('xor edx, edx|nop' if linked else 'xor esi, esi|nop')
    assert pc == loop
    seq(f'mov {node}, qword ptr [{node} + 0x9b0]|inc {n}|cmp {r}, {n}|jne {base+loop:#x}')
    seq(f'mov {r}, {h}|sub {r}, {n}')
    if linked:
        seq('jmp 0x244b9f4')
        pc = zero
        seq('xor r15d, r15d|jmp 0x244b7b4')
        assert pc == multiple
        seq('mov rcx, rax')
        assert pc == 0x9f4
        seq('xor r15d, r15d|cmp rax, 8|jb 0x244b7b4|nop')
    else:
        seq('cmp rcx, 8|jae 0x244b9cb')
        assert pc == zero
        seq('xor r15d, r15d|jmp 0x244ba0e')
        pc = multiple
        seq('mov rdx, rcx|cmp rcx, 8|jb 0x244b9ab')
        assert pc == 0x9cb
        seq('xor r15d, r15d|nop')
    assert pc == chunk
    for k in range(8):
        src = node if k == 0 else 'rax'
        dst = node if k == 7 else 'rax'
        seq(f'mov {dst}, qword ptr [{src} + 0x9b0]')
    seq(f'add {r}, -8|jne {base+chunk:#x}')
    if linked:
        seq('jmp 0x244b7b4')
    else:
        assert pc == 0xa0e
        seq('mov rdi, rax|mov rax, qword ptr [rdi]|test rax, rax|jne 0x244b861')
        assert pc == 0xa1d
    return seen


for side,buf in enumerate((raw,target)):
    rows = check(buf,side,True)
    rejected = []
    for i in rows.values():
        if i.mnemonic == 'nop':
            continue
        p = i.address-va+i.size-1
        bad = bytearray(buf)
        bad[p] ^= 1
        try:
            check(bytes(bad),side)
        except (AssertionError,KeyError):
            rejected.append(p)
            continue
        raise AssertionError(p)
    print('side',side,'instructions',len(rows),'bytes',sum(i.size for i in rows.values()),
          'rejected',len(rejected),rejected)

x,y = 0x9d0-0x6e0,0xa10-0x6e0
left,right = raw[x:x+62],target[y:y+62]
diff = [i for i in range(62) if left[i] != right[i]]
print('loop',left.hex(),right.hex(),'different',diff)
assert diff == [0,2,49,51,58]
assert left[7:49] == right[7:49]
