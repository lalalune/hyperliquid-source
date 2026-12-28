# SPDX-License-Identifier: MIT
from pathlib import Path
from subprocess import run
from hashlib import sha256
import capstone
import tempfile

p = Path(__file__).parent
blob = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(blob).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-007 #3916 Linux x86-64 #115', digest)
print('python3 research/work-items/RE-007-node115-i3916-a/replay.py')
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
fde = {int(a,16):int(b,16) for a,b,*_ in
       (line.split() for line in open('work/index/node-115-fde.tsv') if line.startswith('0x'))}
ops = {}
for start,end in [(0x446c200,0x4472001),(0x3903e70,0x3904062),(0x4472010,0x4472b92),
                  (0x42040f0,0x42044cc),(0x448bc30,0x448c925)]:
    assert fde[start] == end
    code = blob[start-4096:end-4096]
    for i in md.disasm(code,start):
        ops[i.address] = i.mnemonic+' '+i.op_str
    assert i.address+i.size == end
    print(hex(start),hex(end),sha256(code).hexdigest())
for line in """446dd1b je 0x4470e28
446de08 je 0x4470e28
446df29 je 0x446df6c
446df31 cmovs rcx, r8
446df43 cmovns rdx, rdi
446df47 cmp rcx, rdx
446df4a jbe 0x446dfb2
446df7c call 0x3903e70
446dfc2 call 0x3903e70
3903fac dec qword ptr [r14 + 0x10]
446dfeb cmove rax, rdx
446dff8 je 0x446e02e
446e094 cmp byte ptr [rax + 0x508], 1
446e0a0 jne 0x446ebac
446e6c0 call 0x4472010
446e6c5 cmp word ptr [rsp + 0x7a0], 0x1a2
446e6cf jne 0x4470cd6
446eb53 cmovne r8, rax
446eb7a call 0x4472010
446eb7f cmp word ptr [rsp + 0x7a0], 0x1a2
446eb99 jne 0x4470d73
446ebb9 mul rcx
446ebbc seto dl
446ebbf lea rsi, [r13 - 2]
446ebc6 seta sil
446ebcd jne 0x4470bad
446ed88 add rbx, qword ptr [rsp + 0x18]
446ed8d jo 0x446edbb
446eda1 jne 0x446dd10
446eddb cmovno rbx, r14
447255b call 0x42040f0
42043b1 call 0x448bc30
448bdf7 imul rdx, r15
448be04 sub r9, rdx""".splitlines():
    address, expected = line.split(' ',1)
    actual = ops[int(address,16)]
    assert actual == expected,(address,actual)
    print(address,actual)

rows = [line.split('\t') for line in (p/'cases.tsv').read_text(encoding="utf-8").splitlines()]
rust = ['rustc','+1.95.0','--edition=2021']
with tempfile.TemporaryDirectory(dir='work') as tmp:
    t = Path(tmp)
    run(['cargo','+1.95.0','build','--offline','--locked','-j2','--target-dir',t,
         '--manifest-path','src/clearinghouse/Cargo.toml'],check=True)
    run(rust+['--test',p/'adl.rs','-L',f'dependency={t}/debug/deps','--extern',
              f'clearinghouse={t}/debug/libclearinghouse.rlib','-o',t/'integration'],check=True)
    output = run([t/'integration'],check=True,text=True,capture_output=True).stdout
    print(next(line for line in output.splitlines() if line.startswith('test integration::')))
    (t/'main.rs').write_text((p/'main.rs').read_text(encoding="utf-8"), encoding="utf-8")
    source = (p/'adl.rs').read_text(encoding="utf-8")
    def compare(code, control=None):
        (t/'adl.rs').write_text(code, encoding="utf-8")
        run(rust+[t/'main.rs','-o',t/'model'],check=True)
        lines = run([t/'model'],input=''.join(x+'\n' for _,x,_ in rows),
                    text=True,capture_output=True,check=True).stdout.splitlines()
        mismatches = []
        for (name,_,expected),actual in zip(rows,lines,strict=True):
            if actual != expected:
                mismatches.append(name)
            if control is None or name == control:
                print('control' if control else 'match',name,actual)
        if control:
            assert control in mismatches
        else:
            assert not mismatches,mismatches
    compare(source)
    for old,new,case in [
        (' <= self.residual',' < self.residual','skip'),
        ('sequence.saturating_add','sequence.wrapping_add','counter'),
        ('mode == 1','mode != 0','counter'),
        ('n < i64::MAX','n <= i64::MAX','reserved'),
        ('delta.saturating_neg','delta.wrapping_neg','same-min'),
        ('residual.saturating_add','residual.wrapping_add','same-max'),
        ('if !outer_first','if outer_first','reverse')]:
        assert source.count(old)==1
        print(old,'=>',new)
        compare(source.replace(old,new),case)
