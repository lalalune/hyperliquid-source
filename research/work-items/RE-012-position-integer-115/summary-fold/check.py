"""Static dispatch and arithmetic comparison for #3921."""
import sys,struct,random,json
from collections import Counter
from pathlib import Path
here=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import compare,deps,elf,records,src
a,b=0x3beb980,0x3bebd62
c,d=0x448b800,0x448b967
records([(a,b),(c,d),(0x2b91f90,0x2b92582),(0x3c43150,0x3c432f4),(0x38b54b0,0x38b55f3)],
[(0x64e6d20,a),(0x64e95d8,c),(0x64e6dc0,0x3c43150),(0x64e8ba8,0x38b54b0),(0x64e4ea8,0x4524e40),(0x64df620,0x1680cbf)],
[(0x2b91ff5,0x2b9205a),(0x3beba58,0x3beba8e),(0x3bebb13,b),(c,d),(0x38b54b0,0x38b55f3)])
table=0x7cf4cc
dispatch=[table+x for x in struct.unpack_from('<5i',elf,table)]
print(elf[table:table+20].hex(),list(map(hex,dispatch)))
assert dispatch[1:3]==[0x448b847,0x448b890]
magic,=struct.unpack_from('<Q',elf,0x3bebb58-4096)
S=1<<63
U=S*2-1
rng=random.Random(3921)
def oracle(start,marks,tiers,rows,events):
    def add(x,y,signed=True,label='Signed'):
        lo,hi=(-S,S-1) if signed else (0,U)
        if not lo<=x+y<=hi: events.append(label)
        return min(hi,max(lo,x+y))
    blocks=[]
    for include,mode in [(1,1),(0,1),(0,2)]:
        w=[start,0,0,start]
        for k,t,div,off,q,key in rows:
            if not include and t: continue
            i=k-((k*magic)>>75)*10000
            if i>=len(marks):return f'Err(Bounds({i}, {[v&U for v in w]}))'
            p=q*marks[i]
            if marks[i]>=S or not -S<=p<S:return 'Err(Product)'
            n=abs(p)
            if dispatch[mode]==0x448b847:
                if div==0:return 'Err(Division)'
                amt=n//div
            else:
                if key>=50:return 'Err(Tier(MissingMetadata))'
                tier=next((r for r in reversed(tiers) if r[0]<=n),None)
                if not tier:return 'Err(Empty)'
                _,x,b=tier
                if not b:return 'Err(Scale)'
                amt=n//(2*b)-x
                if amt<0:events.append('Borrow');amt=0
            if t==1:
                p=add(p,off,label='Offset')
                amt=max(0,p)
            else:off=0
            w[0]=add(w[0],p)
            w[1]=add(w[1],amt,False,'Unsigned')
            w[2]=add(w[2],n,False,'Unsigned')
            w[3]=add(w[3],off)
        blocks.append([v&U for v in w])
    return f'Ok({blocks})'
inputs,outputs=[],[]
stats=Counter()
edges=[-S,-S+1,-2,-1,0,1,2,S-2,S-1]
pick=rng.choice
for j in range(3000):
    start=pick(edges)
    marks=[1,0,2,S-1]
    tiers=[(0,0,1),(2,1,2),(S-1,3,255)]
    rows=[(pick([0,10000,20001,20002,3]),pick([0,0,1,2]),pick([1,2,2**32-1]),pick(edges),pick(edges),49) for _ in range(j%9)]
    if j%4==0:rows=[(10000,pick([0,0,1]),1,pick(edges),pick(edges),0) for _ in range(8)]
    if j%5==1:
        mode=j%11
        marks[0]=S if mode==0 else 1
        tiers[0]=(int(mode==1),1,int(mode!=2))
        rows.insert(0,(U if mode==3 else 0,int(mode==4),int(mode not in (4,5)),1,0,50 if mode==6 else 0))
    ev=[]
    result=oracle(start,marks,tiers,rows,ev)
    stats[result.split('(')[0] if result.startswith('Ok') else result[4:].split('(')[0].rstrip(')')]+=1
    stats.update(ev)
    outputs.append(result+' ['+', '.join(ev)+']')
    data=[start,*marks,*sum(map(list,tiers),[])]
    for k,t,v,o,q,key in rows:data.extend([k,t+(v<<32),o,q,key])
    inputs.append(' '.join(str(x&U) for x in data)+'\n')
print(json.dumps(dict(cases=len(inputs),counts=stats)))
print(outputs[:3])
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            )
compare(here,src/'summary_fold.rs',deps,inputs,outputs,[
 ('pass != 0','pass == 1'),('tag == 1','tag != 0'),('pass == 2','pass == 1'),
 ('key % 10_000','key % 9_999'),('field(56)','field(52)'),('price < 0','price == -1'),
 ('signed(16)','signed(8)'),('adjusted.max(0)','adjusted.min(0)'),
 ('amount, n','n, amount'),('i == 3','i == 2'),('through(n)','through(n.saturating_sub(1))')])
