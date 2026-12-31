"""RE-012. Static serializer and independent Decimal oracle."""
import sys,runpy,json,random,struct,math
from pathlib import Path
sys.dont_write_bytecode=True
here=Path(__file__).resolve().parent
verify=runpy.run_path(str(here.parent/'group-writeback/check.py'))['verify']
from check import deps,src,elf,records,bits
deps['node115_margin_tree_range']=Path("src/node115-margin-tree-range/lib.rs")
for n in 'tier_search tier tier_binding node115_position_integer margin ratio numeric direct grouped_scan grouped position_cursor response_batch tree_batch position_input account_batch account_response'.split():
    deps[n]=src/('lib.rs' if n=='node115_position_integer' else n+'.rs')
amount=runpy.run_path(str(here.parents[1]/'RE-015-node115-delegator-summary-json/check_amounts.py'))['amount']
def keys(a,*lengths):
    result=[]
    for n in lengths:
        result.append(elf[a:a+n].decode('ascii'))
        print(hex(a),n,result[-1])
        a+=n
    return result
def body(v,rows,t):
    x,y,c,w,p,k=outer
    return json.dumps({x:dict(zip(inner,v[:4])),y:dict(zip(inner,v[4:8])),c:v[8],w:v[9],
        p:[{kind:way,pos:r} for r in rows],k:t},separators=(',',':'),ensure_ascii=False, sort_keys=True)
outer=keys(0x644274,13,18,26,12,14)+keys(0x459e8c,4)
inner=keys(0x644232,12,11,11,15)
kind,pos,way=keys(0x45a144,4)+keys(0x459870,8)+keys(0x642367,6)
assert elf[0x64612b8-8192:0x64612c0-8192]==(6).to_bytes(8,'little')
if __name__=='__main__':
    frames=[(0x2f13fb0,0x2f14148),(0x2ec59e0,0x2ec5b60),(0x2f13cb0,0x2f13dff),
        (0x2ebfd30,0x2ebfeb0),(0x2edf980,0x2edfa63),(0x44a61d0,0x44a6312),
        (0x2ebf720,0x2ebf8ac),(0x2eac1f0,0x2eac3a2),(0x2f15e40,0x2f15e77),
        (0x2ec8ab0,0x2ec8d3e),(0x2ee20a0,0x2ee21bc),(0x2ebd0a0,0x2ebd2b4),(0x2ec9e60,0x2ec9fe0)]
    records(frames+[(0x2f00c30,0x2f018b9),(0x2efa180,0x2efa52b)],
        [(0x64e5bd8,0x44a61d0),(0x64612b0,0x642367)],
        [(0x2f0129e,0x2f012f2),(0x2efa180,0x2efa22a)]+frames)
    rng=random.Random(3921)
    pool=[0,1,1<<63,0x7fefffffffffffff,0xffefffffffffffff,bits(-1e-14)]
    pool += [bits(i/2048)+j for i in range(-31,32,2) for j in (-1,0,1)]
    pool += [rng.getrandbits(64) for _ in range(4096)]
    inputs,answers=[],[]
    for i in range(400):
        raw=pool[10*i:10*i+10]
        v=[struct.unpack('<d',struct.pack('<Q',b))[0] for b in raw]
        if not all(map(math.isfinite,v)):continue
        t=[0,1,2**63,2**64-1][i%4]
        rows=[87,13,254][:i%4]
        inputs.append(' '.join(map(str,[*raw,t,*rows]))+'\n')
        answers.append(body(list(map(amount,v)),[dict(probe=x) for x in rows],t))
    print(inputs[0].strip(),answers[0])
    verify(here,src/'clearinghouse_json.rs',deps,inputs,answers,[
        ('v[4..8]','v[..4]'),('v[9]','v[8]'),(':.10',':.9'),('"-0."','"0."'),
        ('oneWay','oneway'),('rows.iter()','rows.iter().rev()'),('response.milliseconds','response.milliseconds as i64')])
