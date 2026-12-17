"""Tree position batch oracle in sorted key order, independent of cursor updates."""
from collections import Counter
from itertools import product
from pathlib import Path
from struct import pack_into
import sys
import capstone as cs

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/'grouped-flat'))
from check import bits, compare, deps, elf, oracle, records, src, unit

a,b = 0x2370ff0,0x23714de
records([(a,b),(0x238ddb0,0x238dfd4),(0x2c7fd80,0x2c80666)],[],
        [(0x2371030,0x2371036),(0x2371070,0x237109e),(0x23711d4,0x2371278),
         (0x23712c0,0x23712f8),(0x238df81,0x238dfa4),(0x2c7fd91,0x2c7fdd2)])
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
code = {i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
print('capstone',cs.__version__,len(code))
def disp(pc):
    return code[pc].operands[-1].mem.disp
def imm(pc):
    return code[pc].operands[-1].imm
assert imm(0x2371073)==imm(0x23712c5)==0x238ddb0
assert imm(0x2371089)==imm(0x23712df)==0x2c7fd80
assert imm(0x2371096)==imm(0x23712ec)==2
assert disp(0x23712c0)==code[0x2371236].operands[0].mem.disp==80
assert disp(0x237123b)-disp(0x23712c0)==72
initial=imm(0x23711d4)
inputs,outputs=[],[]
stats=Counter()
for kind,w,mode in product('DG',[5,7,9,11],range(8)):
    n=3*w+2
    nodes=[bytearray(904)]+[bytearray(808) for _ in range(3)]
    pack_into('<H',nodes[0],802,2)
    pack_into('<QQQ',nodes[0],808,2048,3072,4096)
    for j in range(3):
        pack_into('<Q',nodes[j+1],704,1024)
        pack_into('<HH',nodes[j+1],800,j,w)
    live,errors={},{}
    for i in range(n):
        j,k=divmod(i,w+1)
        node,slot=(nodes[0],j) if k==w else (nodes[j+1],k)
        empty=[False,True,i<w,k==w,k!=w,i%3==0,i<w,False][mode]
        q=0 if empty else (2 if i%3 else -3)
        bad=mode==6 and i==w
        missing=mode==7 and i==2*w+1
        d=0 if bad or empty else i+1
        pack_into('<Q',node,712+slot*8,10000+i)
        pack_into('<IIqqqqqQII',node,64*slot,i%3,d,i-9,q,91,-2,33,0,
                  51 if missing or empty else 49,0xdeadbeef)
        if empty:
            continue
        if bad or missing:
            err='Numeric(ZeroDivisor)' if bad else 'Tier(MissingMetadata)'
            view='Direct' if kind=='D' else 'Grouped'
            errors[i]=f'Producer({view}({err}))'
            continue
        candidate='miss' if kind=='D' else oracle(
            q,[400000,600000][i%2],0 if i%3 else -700000,
            [500000,250000][i%2],0,1,2,[(0,0,3)])
        live[i]=':'.join(map(str,[65+i,i%3,d,bits((i-9)/unit),bits(float(q)),3,
                                  0 if candidate=='miss' else candidate]))
    for count in range(n+2):
        inputs.append(f'{kind} {count} '+' '.join(x.hex() for x in nodes)+'\n')
        first=min([count,n]+[i+1 for i in [*live,*errors]])
        if first:
            j,k=divmod(first,w+1)
            state=[1,2048+j*1024,0,k,0,0,0,0,count-first]
            if count>n and not live and not errors:
                state[-1]=0
        else:
            state=[1,0,1024,1,0,0,0,0,count]
        rows=[v for i,v in live.items() if i<count]
        cap=max(initial,1<<(len(rows)-1).bit_length()) if rows else 0
        result=next((v for i,v in errors.items() if i<count),
                    'Cursor(PastRoot)' if count>n else ' '.join([str(cap)]+rows))
        stats[result.split()[0]]+=1
        outputs.append(f'{state} {result}')
print(stats)
print(next(x for x in outputs if '] 8 ' in x))
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs",grouped=src/"grouped.rs")
deps.update(position_cursor=src/'position_cursor.rs',response_batch=src/'response_batch.rs')
compare(here,src/'tree_batch.rs',deps,inputs,outputs,[
    ('if retained','if !retained'),
    ('if retained','if retained && input[8] == 0'),
    ('|| *input','|| {let mut s=*input; s[8]=0; s}'),
    ('|| *input','|| {let mut s=*input; s[3]=0; s}'),
    ('|| *input','|| {let mut s=*input; s[8]+=1; s}')])
