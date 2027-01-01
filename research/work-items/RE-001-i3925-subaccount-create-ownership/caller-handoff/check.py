"""MIT. Join #115 creation returns to caller slices with synthetic settings boundaries."""
import csv
import subprocess
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from verify import Create, TESTS, FIXTURE, OUT, SHA, x, check

SP = x.STACK_TOP-0x800
DEST = x.HEAP_BASE+512
ACTOR = DEST+512
STATE = ACTOR+512
START = 0x285cbbe


def handoff(data, patch=None, unwind=False):
    rig = x.Machine(image,patch)
    m, r = rig.memory, rig.regs
    r[x.RSP],r[x.RBP],r[x.R13] = SP,ACTOR,STATE
    m.put_bytes(ACTOR,data[:20])
    m.put_bytes(SP+0x90,data[20:])
    m.write(SP+0x110,8,DEST)
    m.put_bytes(DEST,b'\xcd'*128)
    keys, releases = [], []

    def settings(machine):
        check(r[x.RSI]==STATE+0x7d8 and r[x.RDI]==SP+(0x90 if keys else 0x1b0),'lookup ABI')
        keys.append(m.bytes_at(r[x.RDX],20))
        m.put_bytes(r[x.RDI],bytes(120))

    def drop(machine):
        check(r[x.RDX]==0,'alignment')
        releases.append(r[x.RDI].to_bytes(8,'little')+r[x.RSI].to_bytes(8,'little'))

    m.statics.update(slots)
    rig.slots = {0x3c18260:settings,0x635de30:drop}
    visits = []
    def boundary(machine):
        visits.append(pc)
        if pc in (0x285d041,0x285d0ee):
            check(m.bytes_at(r[x.RDX],20)==keys[1],'child key')
            r[x.RAX] = 123
        elif pc==0x285d070:
            check(r[x.RDI]==STATE+0x980 and r[x.RSI]==123,'first index')
            r[x.RAX] = 0
        elif pc==0x285d0bd:
            check(m.read(r[x.RDI]+8,8)==STATE+0x968 and
                  m.bytes_at(r[x.RDI]+24,20)==keys[1],'vacant')
        elif pc==0x285d103:
            check(r[x.RSI]==STATE+0x3f0 and r[x.RDX]==123 and
                  m.bytes_at(r[x.RCX],20)==keys[1],'second index')
    rig.calls = dict.fromkeys(helpers,boundary)
    pc = START
    for _ in range(200):
        if pc in (0x285ceee,0x285d196):
            break
        if pc==0x285cc57 and unwind:
            r[x.RAX] = 0x771122
            pc = 0x285d17d
        pc = rig.step(x.decode(rig.read_code,pc))
    else:
        raise ValueError('exit')
    if unwind:
        check(pc==0x285d196 and r[x.RDI]==0x771122,'resume')
    else:
        check(pc==0x285ceee,'normal')
        check(visits==([0x285d041,0x285d070,0x285d0bd,0x285d0ee,0x285d103,0x285d10d]
                       if keys else []),'callback order')
    check(len(releases)<=1 and len(keys) in (0,2),'multiplicity')
    return (m.bytes_at(DEST,128)+b''.join(keys).ljust(40,b'\0')+
            b''.join(releases).ljust(16,b'\0'))


image = x.load_image(expected=SHA)
print(SHA,sys.version.split()[0])
slots = {s:image.relative()[s] for s in (0x64e6a48,0x64e6a50,0x64df4a0)}
check(slots=={0x64e6a48:0x366a620,0x64e6a50:0x3c18260,0x64df4a0:0x635de30},'slots')
for slot, addr in slots.items():
    print(hex(slot),*map(hex,image.exact_fde(addr)))
check(image.exact_fde(0x285c7e0)==(0x285c7e0,0x285d19b),'handler')
helpers = (0x2b6e540,0x26fe6d0,0x26f6bd0,0x26f8030,0x26f7480)
for addr in helpers:
    print(*map(hex,image.exact_fde(addr)))
with (TESTS/'sub_account_derive_address_115.tsv').open() as f:
    rows = list(csv.DictReader(f,delimiter='\t', strict=True))
create = Create(image)
cases = []
with FIXTURE.open() as f:
    for idx,full,volume,collision,label,tag in csv.reader(f,delimiter='\t', strict=True):
        got = create.case(rows[int(idx)],int(volume),label,bool(int(full)),int(collision))
        check(got==int(tag,16),'fixture')
        cases.append(create.owner+create.memory.bytes_at(OUT,112))
check(len(cases)==160,'count')
# Distinguish actor from embedded master and exercise high tag byte, padding and zero capacity.
for tag in (0xa2,0x1a1,0x1a2,0x1a3,0xffff):
    cases.append(bytes(range(200,220))+tag.to_bytes(2,'little')+bytes(range(2,112)))
cases.append(cases[-3][:28]+bytes(8)+cases[-3][36:])
oracle = subprocess.check_output([sys.argv[1]],input=b''.join(cases))
check(len(oracle)==184*len(cases),'oracle')
success = 0
for i,data in enumerate(cases):
    expected = oracle[184*i:184*(i+1)]
    out = handoff(data)
    check(out==expected,('handoff',i,out.hex(),expected.hex()))
    if out[0]==7:
        success += 1
        check(handoff(data,unwind=True)==b'\xcd'*128+expected[128:],'cleanup')
    print(i,data.hex(),out.hex())
print('success/cleanup',success,'residual',len(cases)-success)
for idx,addr,old,new in [(0,0x285cbe4,0xc0,0xc1),(0,0x285cbd5,0x98,0xa0),
                         (160,0x285ce96,0x78,0x77),(160,0x285cbc8,1,0)]:
    check(image.blob[image.offset(addr)]==old,'anchor')
    check(handoff(cases[idx],{addr:new})!=oracle[184*idx:184*(idx+1)],'mutation')
    print('rejected',idx,hex(addr),old,new)
