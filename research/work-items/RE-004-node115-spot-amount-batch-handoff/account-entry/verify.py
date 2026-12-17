import collections, hashlib, random, runpy, struct, subprocess, sys
from pathlib import Path
from static_flow import decode, ops, elf, mask

gate = runpy.run_path(str(Path(__file__).resolve().parents[1]/'quantity-threshold/verify.py'))
assert hashlib.sha256(elf).hexdigest()=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
for start,end in [(0x2dba200,0x2dba5d8),(0x2423d30,0x2423e7c),(0x24c55a0,0x24c5767),
                  (0x2d301b0,0x2d30212),(0x2d2e39d,0x2d2e3c2)]:
    decode(start,end,False)

def arg(pc):
    return ops[pc][2][-1][0]

for pc in (0x2d301ee,0x2d30ee9,0x2d2e3b2):
    assert (arg(pc),arg(pc+8))==(0x2dba200,0x2423d30)
assert arg(0x2dba2f4)==0x24c55a0
small,limit,width,stride=map(arg,[0x2dba22d,0x2dba2fe,0x2dba490,0x2423e42])
assert [small,limit,width,stride]==[32,63,20,56]
assert [arg(pc) for pc in (0x2423d5d,0x2423d65,0x2423e49,0x2423dd7)]==[0,8,24,5]
assert [ops[pc][1] for pc in (0x2dba231,0x2dba2fc,0x2dba303)]==['setb','je','jbe']
assert arg(0x24c5673)==arg(0x24c5703)==width
assert arg(0x24c566c)==stride
rng=random.Random(3908)
raw=bytearray()
expected=bytearray()
stats=collections.Counter()
controls=collections.defaultdict(list)
Q=gate['le']
for tree in range(2):
    for n in [0,1,2,11,31,32,33,63,64,65,95]:
        for case in range(64):
            shift=rng.randrange(n+1)
            query=8 if case%5==0 else 7
            keys=sorted(x.to_bytes(width,'big') for x in rng.sample(range(256),n+1))
            if case%2:
                keys=sorted(rng.randbytes(width) for _ in keys)
            vacant=case%4<2 or not n
            account=keys.pop(rng.randrange(n+1)) if vacant else rng.choice(keys[:n])
            keys=keys[:n]
            raw.extend(bytes([tree,n,shift,query])+account)
            rows={}
            for i,k in enumerate(keys):
                value=bytearray(rng.randbytes(104))
                value[8:24]=Q(20)+struct.pack('<d',120.)
                value[48:72]=Q(rng.choice([0,17,mask]))+Q(mask-1)+Q(rng.choice([0,5,mask]))
                raw.extend(k+value)
                rows[k]=bytes([i%2,1])+Q(7)+value
            # Key identity is memcmp over the entire address. Compare the
            # flat sorted result independently of either native search.
            hit=account in rows
            kind=int((tree and n>=small) or (not hit and n>limit))
            if not hit:
                rows[account]=bytes(2)
                controls['no_default'].append((len(expected)+2,n))
            if not hit or query!=7:
                expected.append(0)
                stats['missing']+=1
            else:
                v=bytearray(rows[account][10:])
                amount,fixed,count=struct.unpack_from('<QQQ',v,48)
                amount=min(amount+3,mask)
                v[48:64]=Q(amount)+Q(min(mask,fixed+5))
                result=gate['project'](20,gate['bits'](120.),amount,count,query)
                v[64:84]=result[:8]+bytes([11])*12
                rows[account]=rows[account][:10]+v
                if len(result)==60:
                    expected.extend(b'\1'+result[20:28]+bytes([11])*12+account)
                    stats['queue']+=1
                else:
                    expected.extend(b'\2'+result[20:])
                    stats['signal']+=1
            if not tree and n==64 and hit:
                controls['promote_hit'].append((len(expected),1))
            if tree and n==32:
                controls['demote_equal'].append((len(expected),0))
            stats['promote']+=kind>tree
            stats['demote']+=kind<tree
            expected.extend([kind,len(rows)])
            for k in sorted(rows):
                expected.extend(k+rows[k])
got=subprocess.check_output([sys.argv[1]],input=raw)
assert got==expected
print('matched',2*11*64,dict(stats),len(got),hashlib.sha256(raw).hexdigest(),hashlib.sha256(got).hexdigest())
for name,changes in controls.items():
    assert changes and all(got[i]!=x for i,x in changes)
    print('rejected',name,len(changes))
