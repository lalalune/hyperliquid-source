"""Follow the cache pointer through both collector loops and the producer."""
from contextlib import redirect_stdout
from pathlib import Path
from hashlib import sha256
from collections import Counter
from struct import pack
import io,json,runpy,sys
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
prior=here.parent/'lookup-response'
with redirect_stdout(io.StringIO()) as log:
    previous=runpy.run_path(str(prior/'check.py'))
assert (prior/'offline.log').read_text(encoding="utf-8")==log.getvalue()
print('exact lookup replay',sha256(log.getvalue().encode()).hexdigest())
print(*log.getvalue().splitlines()[-11:],sep='\n')
verify=runpy.run_path(str(here.parent/'group-writeback/check.py'))['verify']
from check import records,oracle,src,elf,digest
ranges=[(0x2b91f90,0x2b92582),(0x2370ff0,0x23714de),(0x2c7fd80,0x2c80666)]
records(ranges,[(0x64e7f28,0x2f063f0),(0x64df4a0,0x635de30)],
        [(0x2b91f90,0x2b91fba),(0x2b9205a,0x2b920bf),(0x2b92240,0x2b9227f),
         (0x2b9242c,0x2b9251b),(0x2370ff0,0x237108e),(0x23711eb,0x23712e4),(0x2c7fd91,0x2c7fdf3),
         (0x2c7fe22,0x2c7fef4),(0x2c7ff26,0x2c7ff33),(0x2c7ffd8,0x2c80041),
         (0x2c80121,0x2c8013b)])
for a,b in ranges:
    print(json.dumps(dict(va=hex(a),size=b-a,target=digest,target_body=sha256(elf[a-4096:b-4096]).hexdigest())))
inputs,answers=[],[]
counts=Counter()
for line,answer in zip(previous['inputs'],previous['outputs'],strict=True):
    fields=line.split()
    suffix=int.from_bytes(bytes.fromhex(fields[11])[16:20],'little')
    def add(w,expected,parts=fields):
        inputs.append(' '.join([str(w%(1<<64)),*parts])+'\n')
        answers.append(expected)
    if '[' not in answer or fields[16][:2]!='00':
        counts['bypass or early stop']+=1
        add(-700000,answer)
        continue
    prefix,tail=answer.split(']',1)
    time,cap,*live=tail.split()
    rows=[x.split(':') for x in live]
    zero=sum(row[1]=='0' for row in rows)
    counts[f'{zero} live zero tags']+=1
    if not zero:
        add(-700000,answer)
        continue
    def event(group):return f'M{group}-1-{suffix} '
    start=prefix.index('[')
    for w in [-700000,-(1<<63),0,1<<62]:
        result=[]
        for row in rows:
            i=int(row[0])-65
            q=2 if i%2==0 else -3
            candidate=oracle(q,900000,w if row[1]=='0' else 0,
                             [500000,250000][i%2],0,1,2,[(0,0,3)])
            result.append(':'.join(row[:-1]+['0' if candidate=='miss' else candidate]))
        output=prefix+'] '+' '.join([time,cap,*result])
        if w==-700000:assert output==answer
        add(w,output[:start]+event(1)+output[start:])
    # Move the last live tag-zero key to a missing group. The direct
    # summary uses the remainder only. Keep all input keys ordered.
    if rows[-1][1]=='0' and int(rows[-1][0])-65==int(fields[3])-1:
        i=int(fields[3])-1
        orig=pack('<Q',10000+i).hex()
        edited=fields.copy()
        assert sum(x.count(orig) for x in fields[18:])==1
        edited[18:]=[x.replace(orig,pack('<Q',20000+i).hex()) for x in fields[18:]]
        expected=prefix[:start]+(event(1) if zero>1 else '')+event(2)
        add(-700000,expected+'Response(Batch(Producer(Grouped(Selection(GroupBounds)))))',edited)
        counts['group stop after miss']+=1
print(json.dumps(counts))
print(next(x for x in answers if 'M2-' in x))
deps=previous['deps']
deps.update(lookup_response=src/'lookup_response.rs',group_cache=src/'group_cache.rs')
verify(here,src/'cached_response.rs',deps,inputs,answers,[
    ('Cache::new(address)','Cache::new([0;20])'),
    ('let word = cache','let word = RefCell::new(Cache::new(address))'),
    ('(a, g, flag)','(a, g+1, flag)'),('(a, g, flag)','(a, g, !flag)'),
    ('(word, (market.helper)','(0, (market.helper)'),
    ('(market.helper)(key, position)','0'),
    ('direct: market.direct','direct: market.groups[1]')])
