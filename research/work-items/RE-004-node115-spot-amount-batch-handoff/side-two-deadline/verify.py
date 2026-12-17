import collections, hashlib, random, runpy, struct, subprocess, sys
from pathlib import Path

# Include the prior raw scalar, staging and queue regression in this run.
prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'initial-queue/verify.py'))
ref = prior['ref']
ops, elf, rip = ref['ops'], ref['elf'], ref['rip']
for pc,target in [(0x2d36b53,0x15ed960),(0x2d36bb3,0x162a9a0),(0x2d36c30,0x16290d0)]:
    slot=rip(pc)
    assert [x for x in struct.iter_unpack('<QQQ',elf[0x6be8:0x6be8+0x163cc8]) if x[0]==slot]==[(slot,8,target)]
    print('relative',hex(slot),hex(target))
assert ops[0x2d36b1d].mnemonic=='cmovne' and ops[0x2d36b21].disp==72
assert ops[0x2d36c38].operands[0].imm==0x2d37075
assert ops[0x2d37132].operands[0].imm==0x2d2e170
assert ref['constant'](0x2d36b4b)==1
fallback=rip(0x2d3707d)
maximum=elf[fallback:fallback+12]
print('fallback',hex(fallback),maximum.hex())
for a,b in [(0x1629143,0x46bcaa),(0x1629269,0x46be3b)]:
    op=next(ref['md'].disasm(elf[a-4096:a-4089],a))
    assert a+op.size+op.disp==b
    print(hex(b),hashlib.sha256(elf[b:b+400]).hexdigest())
days=elf[0x46bcaa:0x46be3b]
flags=elf[0x46be3b:0x46be3b+400]
Q=prior['Q']
M=2**64-1
rng=random.Random(3908)
raw=bytearray()
expected=bytearray()
account=bytes([37])*20
counts=collections.Counter()
years=set()
controls=collections.defaultdict(list)

def pack(year,ordinal,sec,ns):
    return struct.pack('<III',((year<<13)&0xffffffff)+ordinal*16+flags[year%400],sec,ns)

def deadline(y,ordinal,sec,ns):
    if ns>=10**9:
        counts['leap_second']+=1
        ns-=10**9
    carry,sec=divmod(sec+1,86400)
    if not carry:
        return pack(y,ordinal,sec,ns)
    day=365*(y%400)+days[y%400]+ordinal
    if day==146097:
        y,day=y+1,0
    else:
        y-=y%400
    index=day//365
    if day<index*365+days[index]:
        index-=1
    y+=index
    if y>262142:
        counts['fallback']+=1
        return maximum
    ordinal=day-index*365-days[index]+1
    if ordinal==1:
        years.add(y%400)
    return pack(y,ordinal,sec,ns)

def priority(item):
    return (*struct.unpack_from('<iII',item,8),item[20:],int.from_bytes(item[:8],'little'))

for group in range(32):
    counter=[0,M-1,M-65,1<<63][group%4]
    raw.extend(f'{counter}\n'.encode())
    store={}
    queue=[]
    for step in range(96):
        j=group*96+step
        y=j%400-200 if j<400 else rng.choice([262142,-262143,0,1900,2000,2026])
        last=366-(flags[y%400]>>3)
        ordinal=last if j<400 or j%3 else rng.randint(1,last-1)
        sec=86399 if j<400 or j%4 else rng.choice([0,59,86398])
        ns=rng.choice([0,999999999,1000000000,1999999999]) if sec%60==59 else 0
        clock=pack(y,ordinal,sec,ns)
        words=struct.unpack('<III',clock)
        row=[1,0,rng.getrandbits(64),rng.getrandbits(64),rng.getrandbits(64),0,0,0,0,0,1,1,3,418,2]
        if j>=400 and step%17==0:
            row[1]=M
        elif j>=400 and step%23==0:
            row[13]=0
        raw.extend((' '.join(map(str,row+list(words)))+'\n').encode())
        key=counter
        result=ref['oracle'](row)
        if result!='skip':
            counter=(key+1)&M or M
            if key==M:
                controls['wrap'].append((len(expected),bytes(8)))
        expected.extend(Q(counter))
        if result in ('skip','PairIndex'):
            counts[result]+=1
            expected.append(0 if result=='skip' else 2)
        else:
            counts['success']+=1
            due=deadline(y,ordinal,sec,ns)
            stamp=prior['stamp'](*words)
            value=Q(*row[1:6],stamp,0,0,1)+due+account
            counts['overwrite']+=key in store
            store[key]=value
            present,price,a,b,c,interval=map(int,result.split())
            slot=bytearray([165]*712)
            slot[:24]=Q(4,present,price)
            slot[56]=2
            slot[64:104]=Q(a,b,c,interval,stamp)
            slot[104:127]=account+bytes(3)
            slot[128:136]=Q(1<<63)
            slot[152:192]=Q(key)+clock+account
            expected.extend(bytes([1])+Q(key)+slot)
            item=Q(key)+due+account
            i=len(queue)
            queue.append(item)
            while i and priority(item)<priority(queue[(i-1)//2]):
                queue[i]=queue[(i-1)//2]
                i=(i-1)//2
            queue[i]=item
            controls['unchanged clock'].append((len(expected)+2+i*40+8,clock))
        expected.extend([len(queue)]*2)
        expected.extend(b''.join(queue))
    counts['tree']+=len(store)>64
    expected.extend([int(len(store)>64),len(store)])
    for key in sorted(store):
        expected.extend(Q(key)+store[key])
got=subprocess.check_output([sys.argv[3]],input=raw)
if got!=expected:
    i=next((i for i,(a,b) in enumerate(zip(got,expected)) if a!=b),min(len(got),len(expected)))
    raise AssertionError((i,got[i:i+16].hex(),expected[i:i+16].hex()))
assert len(years)==400
print('matched',j+1,len(years),dict(counts),len(got),hashlib.sha256(raw).hexdigest(),hashlib.sha256(got).hexdigest())
for name,cases in controls.items():
    rejected=sum(got[i:i+len(x)]!=x for i,x in cases)
    print('control',name,rejected,len(cases))
    assert rejected>0
