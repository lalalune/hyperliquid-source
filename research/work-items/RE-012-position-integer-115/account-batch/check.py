"""RE-012 #3921 resolved account to response."""
from collections import Counter
from datetime import date
from itertools import product
from pathlib import Path
from struct import pack, pack_into
import sys
import capstone as cs
here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/'grouped-flat'))
from check import bits, compare, deps, elf, oracle, records, src, unit
a,b=0x2b91f90,0x2b92582
records([(a,b),(0x2370ff0,0x23714de),(0x2c7fd80,0x2c80666)],
        [(0x64e6d20,0x3beb980),(0x64e5078,0x446bdd0)],
        [(a,0x2b920bf),(0x2b92240,0x2b9227f),(0x2371001,0x2371017),
         (0x237123b,0x2371249),(0x2c7fd91,0x2c7fdef),(0x2c7fe57,0x2c7fe9c),
         (0x2b92380,0x2b9245f)])
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
code={i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
print('capstone',cs.__version__,len(code))
def imm(pc):
    return code[pc].operands[-1].imm
assert imm(0x2b9227a)==0x2370ff0
assert [imm(x) for x in (0x2b92383,0x2b923c1,0x2b92400,0x2b92419)]==[13,511,86400,1000]
assert code[0x2b9245b].operands[0].mem.disp==104
assert code[0x2b92093].mnemonic=='cmovne'
assert code[0x2b92428].mnemonic=='cmovg'
assert code[0x2b92084].operands[-1].mem.disp==4 and imm(0x2b9208c)==96

def timestamp(y,d,s,n):
    # Independent ordinal check for calendar dates, register equations
    # for full packed range including nonpositive years.
    c=y-1
    cycles=0 if y>0 else ((1-y)*imm(0x2b923a2)>>imm(0x2b923a9))+1
    c+=cycles*imm(0x2b923af)
    century=c*imm(0x2b923d7)>>imm(0x2b923e5)
    days=d-146097*cycles+(c*imm(0x2b923cb)>>2)-century+(century>>2)-719163
    ms=max(0,(days*86400+s)*1000+(n*imm(0x2b9240e)>>imm(0x2b92415)))
    if 1<=y<=9999:
        delta=(date(y,1,1)-date(1970,1,1)).days+d-1
        assert ms==max(0,(delta*86400+s)*1000+n//1000000)
    return pack('<iII',(y<<13)+(d<<4)+13,s,n),ms

dates=[timestamp(y,d,s,n) for y,d,s,n in [
    (1969,365,86399,999999999),(1970,1,0,999999),(1970,1,0,1000000),
    (2000,61,1,999999999),(2100,60,65536,1000000001),(2400,366,86399,123456789),
    (0,1,0,0),(-262144,511,2**32-1,0),(262143,511,2**32-1,2**32-1)]]
inputs,outputs=[],[]
stats=Counter()
for tag,di,mode in product([0,1,255],range(len(dates)),range(6)):
    inline=dates[di]
    indirect=dates[(di+3)%len(dates)]
    descriptor=pack('<I',tag)+inline[0]
    obj=bytes(96)+indirect[0]
    time=(inline if tag else indirect)[1]
    rows=[]
    leaf=bytearray(808)
    pack_into('<H',leaf,802,11)
    live=[]
    error=None
    for i in range(11):
        q=0 if (mode==1 or mode==2 and i<6 or mode==3 and i%2) else (2 if i%3 else -3)
        divisor=0 if mode==4 and i==3 or not q else i+1
        tier=51 if mode==5 and i==9 or not q else 49
        row=pack('<QIIqqqqqQII',10000+i,i%3,divisor,i-9,q,91,-2,33,0,tier,0xdeadbeef)
        rows.append(row)
        leaf[i*64:i*64+64]=row[8:]
        leaf[712+i*8:720+i*8]=row[:8]
        if not q:
            continue
        if not divisor or tier==51:
            err='Numeric(ZeroDivisor)' if not divisor else 'Tier(MissingMetadata)'
            error='Batch(Producer('+('Direct' if tag else 'Grouped')+'('+err+')))'
            continue
        cand='miss' if tag else oracle(q,[400000,600000][i%2],0 if i%3 else -700000,
            [500000,250000][i%2],0,1,2,[(0,0,3)])
        live.append(':'.join(map(str,[65+i,i%3,divisor,bits((i-9)/unit),bits(float(q)),3,
                                     0 if cand=='miss' else cand])))
    cap=max(4,1<<(len(live)-1).bit_length()) if live else 0
    result=error or ' '.join([str(time),str(cap)]+live)
    def case(header,flat=b'x',node=None,out=result,context=obj):
        parts=[*header,descriptor.hex(),context.hex(),flat.hex()]
        if node:
            parts.append(node.hex())
        inputs.append(' '.join(map(str,parts))+'\n')
        outputs.append(out)
        stats[out.split()[0] if not out[0].isdigit() else 'ok']+=1
    for head in [0,1,5,9,12,13,25]:
        physical=[bytes([255])*72]*13
        for i,row in enumerate(rows):
            physical[(head+i)%13]=row
        case([13,4096,head,11],b''.join(physical))
    case([2**63,1024,0,11],node=leaf)
    case([2**63,0,37,99],out=f'{time} 0')
    case([0,8,99,0],out=f'{time} 0')
    case([13,4096,1,11],out='Image')
    case([2**63,1024,0,1],out='Batch(Cursor(Image))')
    if not tag:
        case([0,8,0,0],out='Image',context=obj[:-1])
print(stats)
print(outputs[0],outputs[36*13])
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs",grouped=src/"grouped.rs")
deps.update(position_cursor=src/'position_cursor.rs',response_batch=src/'response_batch.rs')
deps.update(tree_batch=src/'tree_batch.rs',position_input=src/'position_input.rs')
compare(here,src/'account_batch.rs',deps,inputs,outputs,[
    ('descriptor[0] != 0','descriptor[0] == 1'),
    ('96..108','95..107'),('date >> 4','date >> 5'),
    ('1_000_000','1_000_001'),('719163','719162'),
    ('[first, last]','[last, first]'),('state[4]','state[3]'),
    ('state[0] == 2','state[0] != 1')])
