"""Compare both native iterators statically and check joined responses."""
from pathlib import Path
from struct import pack,pack_into,unpack_from
from hashlib import sha256
from collections import Counter
import json,sys
here=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import bits,compare,deps,elf,oracle,records,src,unit
a,b=0x37c5ba0,0x238ddb0
records([(a,a+548),(b,b+548),(0x3beb980,0x3bebd62),(0x2b91f90,0x2b92582),
         (0x2370ff0,0x23714de),(0x2c7fd80,0x2c80666)],
        [(0x64df830,0x1680c10),(0x64e6d20,0x3beb980),(0x64e5078,0x446bdd0)],
        [(0x2b91ff5,0x2b920c3),(0x2b921f4,0x2b9227a),(0x3beb980,0x3bebb21),
         (a,a+548),(b,b+548),(0x2371070,0x237109e),(0x2c7fd91,0x2c7fdd6),(0x2c7feea,0x2c7ff0e)])
def body(x):return elf[x-4096:x-4096+548]
diff=[i for i,(x,y) in enumerate(zip(body(a),body(b))) if x!=y]
print('raw differences',diff)
fields=[521,527,536,542]
assert diff==[i+j for i in fields for j in range(4)]
for x in [a,b]:
    refs=[x+i+4+unpack_from('<i',body(x),i)[0] for i in fields]
    assert refs[1::2]==[0x64df830]*2
    print(json.dumps(dict(va=hex(x),size=548,sha256=sha256(body(x)).hexdigest(),
          raw_equal_bytes=548-len(diff),refs=list(map(hex,refs)),kind='target-to-target')))
inputs,outputs=[],[]
counts=Counter()
S=1<<63
def case(tree,grouped,n,seed,variant):
    # Create keys in sorted order before distributing rows to physical stores.
    rows=[]
    live=[]
    totals=[seed,0,seed,0,seed,0,seed,0,0,-seed]
    for i in range(n):
        q=0 if (i+variant)%4==0 else (-3 if i%2 else 2)
        tag=(i+variant)%3
        div=i+1
        adj=(i-7)*50001
        tier=48+i%2
        if variant==6 and i==0:q=div=0
        if variant==7 and i==0:q=tag=0;tier=50
        if variant==8 and i==0:q=1;tag=1;tier=50
        rows.append(pack('<QIIqqqqqQII',10000+i,tag,div,adj,q,91,-2,33,0,tier,0xdeadbeef))
        price=[400000,600000][i%2]
        p=q*price
        magnitude=abs(p)
        for j in ([0] if tag else [0,4]):
            def sat(x):return max(-S,min(S-1,x))
            delta=adj if tag==1 else 0
            totals[j]=sat(totals[j]+p+delta)
            totals[j+1]+=magnitude
            totals[j+2]=sat(totals[j+2]+delta)
            totals[j+3]+=max(0,p+delta) if tag==1 else magnitude//max(div,1)
        if not tag:totals[8]+=magnitude//6
        if q:
            candidate='miss' if not grouped else oracle(q,900000,0 if tag else -700000,[500000,250000][i%2],0,1,2,[(0,0,3)])
            live.append(':'.join(map(str,[65+i,tag,div,bits(adj/unit),bits(float(q)),bits(abs(q)*(900000 if grouped else price)/unit),3,0 if candidate=='miss' else candidate])))
    physical=[]
    if tree:
        if n==17:
            nodes=[bytearray(904)]+[bytearray(808) for _ in range(3)]
            pack_into('<HQQQ',nodes[0],806,0,2048,3072,4096)
            pack_into('<H',nodes[0],802,2)
            for i in range(3):
                pack_into('<Q',nodes[i+1],704,1024)
                pack_into('<HH',nodes[i+1],800,i,5)
        else:
            nodes=[bytearray(808)]
            pack_into('<H',nodes[0],802,n)
        for i,row in enumerate(rows):
            j,k=divmod(i,6)
            node,t=((nodes[0],j) if k==5 else (nodes[j+1],k)) if n==17 else (nodes[0],i)
            node[64*t:64*t+64]=row[8:]
            node[712+8*t:720+8*t]=row[:8]
        header=[S,1024 if n else 0,int(n==17),n]
        physical=[bytes(72),*nodes]
    else:
        cap=n+1
        head=variant%cap
        slots=[bytes(72)]*cap
        for i,row in enumerate(rows):slots[(head+i)%cap]=row
        header=[cap,4096,head+cap*(variant%2),n]
        physical=[b''.join(slots)]
    dt=(1970<<13)+16
    desc=pack('<Iiii',int(not grouped),dt,1,234567890)
    indirect=bytes(96)+pack('<iii',dt,2,0)
    data=[*header,12,13,14,15,16,seed%(2*S),(-seed)%(2*S),desc.hex(),indirect.hex(),*[p.hex() for p in physical]]
    inputs.append(' '.join(map(str,data))+'\n')
    if n and variant==6:out='0 Summary(Division)'
    elif n and variant==7:out='0 Summary(Tier(MissingMetadata))'
    elif n and variant==8:out='1 Response(Batch(Producer('+('Grouped' if grouped else 'Direct')+'(Tier(MissingMetadata)))))'
    else:
        cap=max(4,1<<(len(live)-1).bit_length()) if live else 0
        out=' '.join([f'1 {[bits(v/unit) for v in totals]}',str(2000 if grouped else 1234),str(cap),*live])
    counts[out.split()[1].split('[')[0] or 'ok']+=1
    outputs.append(out)
for tree in [False,True]:
 for grouped in [False,True]:
    for n in [0,1,2,5,11,17]:
        for seed in [-S+1,-12345678,0,7654321,S-1]:
            for variant in range(9):case(tree,grouped,n,seed,variant)
print(json.dumps(dict(cases=len(inputs),counts=counts)))
print(outputs[100])
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs",grouped=src/"grouped.rs")
deps.update(position_cursor=src/'position_cursor.rs',response_batch=src/'response_batch.rs')
deps.update(tree_batch=src/'tree_batch.rs',position_input=src/'position_input.rs')
deps.update(account_batch=src/'account_batch.rs')
deps.update(account_response=src/'account_response.rs',summary_fold=src/'summary_fold.rs')
compare(here,src/'snapshot_response.rs',deps,inputs,outputs,[
 ('words[9]','words[8]'),('state[1] = state[3]','state[1] = state[4]'),
 ('row[8..68]','row[12..72]'),('remaining = len','remaining = len.saturating_sub(1)'),
 ('account_word: account_word()','account_word: 0'),('state[0] != 2','state[0] == 0'),
 ('context.direct','context.groups[1]'),('context.direct','&context.direct[..1]')])
