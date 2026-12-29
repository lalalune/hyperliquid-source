"""MIT. Static allocation branch and repeated registration comparison."""
from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from struct import pack
from subprocess import check_output

here = Path(__file__).resolve().parent
base = run_path(str(here.parent/'address-index/replay.py'))
common = base['common']
frame = 'pc=00000000043bd550..00000000043bd639'
assert base['frames'].count(frame)==1
print(frame)
rows = common['decode'](0x43bd550,0x43bd639)
common['check'](rows,{
    0x43bd558:'mov rax, r9',0x43bd55b:'mov r15, r8',0x43bd564:'mul rcx',
    0x43bd567:'mov r14, rax',0x43bd597:'test rsi, rsi',0x43bd59a:'je 0x43bd5d3',
    0x43bd5d3:'test r14, r14',0x43bd5d6:'je 0x43bd617',
    0x43bd5d8:'cmp r15, 0x11',0x43bd5dc:'setb al',0x43bd5df:'cmp r15, r14',
    0x43bd5e2:'setbe cl',0x43bd5e5:'test al, cl',0x43bd5e7:'jne 0x43bd5fe',
    0x43bd5fe:'mov rdi, r14',0x43bd601:'call qword ptr [rip + 0x2121e79]',
    0x43bd607:'test rax, rax',0x43bd60a:'jne 0x43bd61a',
    0x43bd61a:'mov qword ptr [rbx + 8], rax',0x43bd623:'xor r12d, r12d',
    0x43bd62a:'mov qword ptr [rbx], r12'})
call = rows[0x43bd601]
slot = call.address+call.size+call.operands[0].mem.disp
rel = check_output(['readelf','-rW',base['elf']],text=True).splitlines()
line, = [s for s in rel if s.startswith(f'{slot:016x} ')]
assert 'R_X86_64_RELATIVE' in line and line.split()[-1]=='6355830'
print(line.rstrip())

def ring(cap,width,ptr):
    keys,records,raw = [],[],[bytes(width)]*cap
    head = 0
    while True:
        key,row = yield
        n = len(keys)
        if n==len(raw):
            raw.extend([bytes(width)]*max(4-n,n))
            if n and head*2>=n:
                head += len(raw)-n
        pos = bisect_left(keys,key)
        keys.insert(pos,key)
        records.insert(pos,row)
        head = (head-int(pos*2<=n))%len(raw)
        for j,record in enumerate(records):
            raw[(head+j)%len(raw)] = record
        yield pack('<4Q',len(raw),ptr,head,n+1),b''.join(raw)

def expected():
    for mask in range(3):
        left = ring(2 if mask&1 else 0,104,16)
        right = ring(2 if mask&2 else 0,48,24)
        for n in range(64):
            user = bytes([37*n%67])*20
            code = f'{53*n%67:02}'.encode()
            a = user+bytes(4)+pack('<10Q',2,2000+8*n,2,0,4,0,0,0,0,0)
            b = pack('<3Q',2,1000+8*n,2)+user+bytes(4)
            next(left)
            next(right)
            ha,ra = left.send((user,a))
            hb,rb = right.send((code,b))
            yield (ha+hb+ra+rb+code*2).hex()

out = common['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
for i,(actual,want) in enumerate(zip(out.splitlines(),expected(),strict=True)):
    assert actual==want,i
print('paired snapshots',i+1,'unsupported conversions 3 invalid IDs 5 volume rejection 1')
print('all outputs',sha256(out.encode()).hexdigest())
