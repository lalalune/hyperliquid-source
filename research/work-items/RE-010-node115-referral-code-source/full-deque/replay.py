"""MIT. Static call bindings and full referral ring differential."""
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from struct import pack
from subprocess import check_output

here = Path(__file__).resolve().parent
base = run_path(str(here.parent/'address-index/replay.py'))
common = base['common']
rel = check_output(['readelf','-rW',base['elf']],text=True).splitlines()
rows = {}
for lo,hi in [(0x455f3e0,0x455f470),(0x455f6f0,0x455f794),
              (0x43bc210,0x43bc274),(0x43bc3d0,0x43bc434),
              (0x4548960,0x4548aa0),(0x45479a0,0x4547aca)]:
    frame = f'pc={lo:016x}..{hi:016x}'
    assert base['frames'].count(frame)==1
    print(frame)
    rows.update(common['decode'](lo,min(hi,lo+54) if lo in (0x4548960,0x45479a0) else hi))

facts = {}
for va,dest in [(0x4548989,'455f3e0'),(0x45479c9,'455f6f0'),
                (0x455f3eb,'43bc210'),(0x455f6fb,'43bc3d0'),
                (0x455f446,'memmove@'),(0x455f762,'memmove@'),
                (0x455f46a,'memcpy@'),(0x455f78e,'memcpy@'),
                (0x43bc26e,'141e264'),(0x43bc42e,'141e264')]:
    op = rows[va]
    slot = va+op.size+op.operands[0].mem.disp
    line, = [x for x in rel if x.startswith(f'{slot:016x} ')]
    assert dest in line if '@' in dest else 'R_X86_64_RELATIVE' in line and line.split()[-1]==dest
    print(hex(va),line.rstrip())
    facts[va] = ('jmp' if dest=='memcpy@' else 'call')+f' qword ptr [rip + {hex(slot-va-6)}]'
for va,width in [(0x43bc210,104),(0x43bc3d0,48)]:
    for off,op in [(13,'lea rax, [rsi + rsi]'),(17,'cmp rax, 5'),(21,'mov r14d, 4'),
                   (27,'cmovae r14, rax'),(38,'mov r8d, 8'),(44,f'mov r9d, {hex(width)}'),
                   (53,'call 0x43bd550'),(62,f'je {hex(va+84)}'),
                   (69,'mov qword ptr [rbx + 8], rax'),(73,'mov qword ptr [rbx], r14')]:
        facts[va+off] = op
for va,end,copy,store in [(0x455f3e0,0x455f450,0x455f456,0x455f44c),
                          (0x455f6f0,0x455f76c,0x455f772,0x455f768)]:
    facts.update({va+34:f'jbe {hex(end)}',va+51:'setbe sil',va+64:'setb dil',
                  va+68:'or dil, sil',va+75:f'jne {hex(copy)}',store:'mov qword ptr [rbx + 0x10], r14'})
facts.update({0x455f410:'cmp rdx, rcx',0x455f720:'cmp rcx, rax',
              0x455f42d:'sub r14, rdx',0x455f73d:'sub r14, rcx',
              0x4548984:'jne 0x4548996',0x45479c4:'jne 0x45479d6'})
common['check'](rows,facts)

# Reuse the prior paired caller, varying only capacity and length.
probe = (here.parent/'deque-registration/probe.rs').read_text()
assert sha256(probe.encode()).hexdigest()=='c7a611d5940fb009e5ad1be5f73b71bdff79d22a09336c0469efcc6021a2d32b'
probe = probe.replace('[64, 65]', '[31, 32, 63, 64]').replace('0..cap {\n            if cap >= 64 && n + 1 != cap {\n                continue;\n            }','[cap] {')
probe = probe.replace('cap >= 64 && ![0, 1, 31, 63]', 'cap > 9 && ![0, 1, cap/2, cap-1]')

def ring(n,h,items,pos,item,slot):
    cap = max(4,n*2)
    start = h if h < n-h else cap-(n-h)
    # Preserve stale storage. Overlay all live records by logical rank.
    raw = items[-h:]+items[:-h]+[bytes(len(item))]*(cap-n)
    items.insert(pos,item)
    start = (start-int(2*pos<=n))%cap
    for j,v in enumerate(items):
        raw[(start+j)%cap] = v
    return pack('<4Q',cap,slot,start,n+1),b''.join(raw)

def expected():
    for n in [*range(1,10),31,32,63,64]:
        for h in (range(n) if n<=9 else [0,1,n//2,n-1]):
            for pos in range(n+1):
                if n==64:
                    yield 'conversion'
                    continue
                user = bytes([2*pos])*20
                a = [bytes([2*i+1])*104 for i in range(n)]
                b = [pack('<3Q',1,10000+i,1)+bytes([2*i+1])*24 for i in range(n)]
                x = user+bytes(4)+pack('<10Q',1,2000,1,0,4,0,0,0,0,0)
                y = pack('<3Q',1,1000,1)+user+bytes(4)
                ha,sa = ring(n,h,a,pos,x,1)
                hb,sb = ring(n,n-h-1,b,n-pos,y,2)
                yield (ha+hb+sa+sb+bytes([2*(n-pos)])*2).hex()

out = common['run_probe'](probe)
actual = out.splitlines()
for i,(a,b) in enumerate(zip(actual,expected(),strict=True)):
    assert a==b,i
print('paired growth',len(actual)-actual.count('conversion'),'conversion exits',actual.count('conversion'))
print('all outputs',sha256(out.encode()).hexdigest())
