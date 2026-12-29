"""MIT. Offline split-slice comparison for #115 entry positions."""
from pathlib import Path
from runpy import run_path
import subprocess as sp
from contextlib import redirect_stdout
from io import StringIO
from hashlib import sha256

base = Path(__file__).resolve().parent.parent/'volume-deque/replay.py'
assert sha256(base.read_bytes()).hexdigest() == '4aa8c4374e47ae4b34b055dcf7bfe4924f8f69da72f6dda57faa4377478cbdc5'
common = run_path(str(base))
elf = 'artifacts/node/115/hl-node'
frames = sp.check_output(['readelf','-wf',elf],text=True)
print(sp.check_output(['readelf','-v'],text=True).splitlines()[0])
rel = next(x for x in sp.check_output(['readelf','-rW',elf],text=True).splitlines()
           if x.startswith('00000000064dfb50 '))
assert 'memcmp@GLIBC' in rel
print(rel.rstrip())

def verify(bounds, windows, facts):
    for a,b in bounds:
        f = f'pc={a:016x}..{b:016x}'
        assert frames.count(f) == 1
        print(f)
    rows = {}
    with redirect_stdout(StringIO()) as out:
        for a,b in windows:
            assert any(lo<=a<b<=hi for lo,hi in bounds)
            rows.update(common['decode'](a,b))
    for line in out.getvalue().splitlines():
        print(line.rstrip())
    for i in rows.values():
        if i.mnemonic=='call' and i.op_str.startswith('qword ptr [rip'):
            if i.address >= 0x4556550:
                assert i.address+i.size+i.operands[0].mem.disp == 0x64dfb50
    common['check'](rows,facts)
    return rows

def position(first,second,key):
    # Split at physical zero, then select one slice by its first key.
    offset = 0
    part = first
    if second and second[0] == key:
        return f'Occupied({len(first)})'
    if second and second[0] < key:
        part,offset = second,len(first)
    size,idx = len(part),0
    if not size:
        return 'Vacant(0)'
    while size>1:
        half = size//2
        if part[idx+half] <= key:
            idx += half
        size -= half
    if part[idx] == key:
        return f'Occupied({idx+offset})'
    return f'Vacant({idx+offset+(part[idx]<key)})'

def compare(expected):
    result = common['run_probe']((Path(__file__).parent/'probe.rs').read_text(encoding="utf-8")).splitlines()
    assert len(expected)==len(result)
    for i,(a,b) in enumerate(zip(expected,result)):
        assert a==b,(i,a,b)
    print('matches',len(result),'sha256 lines',sha256(('\n'.join(result)+'\n').encode()).hexdigest())

if __name__=='__main__':
    body = (0x4556550,0x4556717)
    r = verify([body,(0x3ccb770,0x3ccbba4),(0x3c193d0,0x3c1a24b)],
        [body,(0x3ccb8ad,0x3ccb8e1),(0x3ccb965,0x3ccb99d),(0x3ccb9bf,0x3ccb9df),(0x3c19653,0x3c1967f)],{
        0x455655b:'mov rax, qword ptr [rdi + 0x18]',0x4556565:'je 0x45565d3',
        0x4556567:'mov r14, qword ptr [rdi]',0x455656a:'mov rbp, qword ptr [rdi + 0x10]',
        0x4556583:'jbe 0x45565da',0x4556585:'mov rdi, qword ptr [rdi + 8]',
        0x4556589:'mov edx, 0x14',0x45565aa:'je 0x4556705',0x45565b5:'jne 0x455667f',
        0x45565e0:'imul rcx, rbp, 0x68',0x4556616:'shr rbx, 1',0x455663c:'cmovg r13, r12',
        0x4556662:'shr eax, 0x1f',0x4556675:'xor eax, eax',0x45566ca:'cmovg rbp, rbx',
        0x45566ff:'setne al',0x4556702:'add r14, rbp',0x4556705:'mov rdx, r14',
        0x3ccb8c8:'call 0x4556550',0x3ccb96e:'cmp rax, 1',0x3ccb9d3:'mov qword ptr [rax], 1',
        0x3c19653:'lea rsi, [rax + 0xf8]',0x3c19665:'call 0x3ccb770',0x3c19674:'mov word ptr [rbp], 0xa8'})
    width = r[0x4556589].operands[-1].imm
    stride = r[0x45565e0].operands[-1].imm
    expected = []
    for cap in [1,2,3,7,16,32,64,65]:
        for head in range(cap):
            for size in sorted({0,1,cap//2,cap-1,cap}):
                raw = bytearray([255])*stride*cap
                for j in range(size):
                    raw[(head+j)%cap*stride:(head+j)%cap*stride+width] = (2*j+1).to_bytes(width,'big')
                keys = [raw[i:i+width] for i in range(0,len(raw),stride)]
                for key in range(2*size+1):
                    expected.append(position(keys[head:head+size],keys[:max(0,size+head-cap)],key.to_bytes(width,'big')))
    compare(expected)
