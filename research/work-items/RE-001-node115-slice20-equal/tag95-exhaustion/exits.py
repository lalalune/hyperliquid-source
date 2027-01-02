"""RE-010 #3914. Complete the queue exits and account for both FDE extents."""
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'tag95-initial-cursors'))
from check import images,decode,md

# Entry offsets from the dispatch, cursor, successor, decision and final descent packets.
regions={
 '4same':{
  'dispatch':[(0,0),(0x50,0x50),(0x372,0x2f2)],
  'initial':[(0x93,0x93),(0x109,0xf9)],
  'successor':[(0x2b5,0x235),(0x423,0x3f3)],
  'decision':[(0x4e2,0x4b2)],
  'queue_exit':[(0x554,0x4fd)],
  'tree_exit':[(0x56c,0x515)],
  'false':[(0x5af,0x55f)],
  'return':[(0x5b1,0x561)],
  'errors':[(0x663,0x613)]},
 '5order':{
  'dispatch':[(0,0),(0x81,0x81),(0x2b4,0x2a4)],
  'initial':[(0xc6,0xc6),(0x306,0x2f6)],
  'successor':[(0x1f2,0x1e2),(0x466,0x434)],
  'right_value':[(0x523,0x4f3)],
  'decision':[(0x530,0x500)],
  'queue_exit':[(0x595,0x541)],
  'greater':[(0x5b0,0x55c)],
  'tree_exit':[(0x5b4,0x560)],
  'return':[(0x60b,0x5b9)],
  'errors':[(0x6b4,0x663)]}}


def edges(i):
    if i.mnemonic=='ret':
        return []
    fall=i.address+i.size
    if i.mnemonic.startswith('j'):
        if not (i.operands[0].type==2):
            raise AssertionError()
        return [i.operands[0].imm]+([] if i.mnemonic=='jmp' else [fall])
    return [fall]


def partition(body,rows,k,base):
    seeds={pair[k]:name for name,pairs in rows.items() for pair in pairs}
    labels={pc:'errors' for pc in body if pc>=rows['errors'][0][k]}
    todo=list(seeds.items())
    while todo:
        x,name=todo.pop()
        if x in labels:
            if not (labels[x]==name):
                raise AssertionError()
            continue
        labels[x]=name
        for y in edges(body[x]):
            if y not in seeds and y not in labels:
                todo.append((y,name))
            elif y not in seeds and labels[y]!='errors':
                if not (labels[y]==name):
                    raise AssertionError((hex(x),hex(y),name,labels[y]))
    lengths=Counter()
    links=Counter()
    for pc,i in body.items():
        if pc not in labels:
            if not (i.mnemonic=='nop'):
                raise AssertionError((hex(pc),i.mnemonic))
            labels[pc]='padding'
        name=labels[pc]
        lengths[name]+=i.size
        if name not in ('errors','padding'):
            for y in edges(i):
                if name!=labels[y]:
                    links[name,labels[y]]+=1
        print(hex(base+pc),i.bytes.hex(),name,i.mnemonic,i.op_str or '-')
    return lengths,links


def check_exit(sym,t,c):
    rows=regions[sym]
    a,b=rows['queue_exit'][0]
    end,stop=rows['tree_exit'][0]
    jump=dict(rows['tree_exit']+rows['return'])
    pairs=[]
    while a<end:
        u,v=t[a],c[b]
        if not (u.mnemonic==v.mnemonic):
            raise AssertionError()
        if u.mnemonic.startswith('j'):
            if not (u.bytes[0]==v.bytes[0] and jump[u.operands[0].imm]==v.operands[0].imm):
                raise AssertionError()
        elif sym=='4same':
            if not (u.op_str.replace('rdi','rdx')==v.op_str):
                raise AssertionError()
        else:
            if not (u.op_str.replace('r12','temp').replace('r15','r12').replace('temp','r15')==v.op_str):
                raise AssertionError()
        pairs.append((u,v))
        a+=u.size
        b+=v.size
    if not ((a,b)==(end,stop)):
        raise AssertionError()
    return pairs


for sym,base,target,rust in images(Path(sys.argv[1])):
    t,c=decode(target),decode(rust)
    pairs=check_exit(sym,t,c)
    controls=0
    for u,v in pairs:
        for body,i in ((t,u),(c,v)):
            for k in range(i.size):
                data=bytearray(i.bytes)
                data[k]^=1
                ops=list(md.disasm(bytes(data),i.address))
                if len(ops)==1 and ops[0].size==i.size:
                    body[i.address]=ops[0]
                    try:
                        check_exit(sym,t,c)
                    except (AssertionError,KeyError):
                        pass
                    else:
                        raise AssertionError(('miss',hex(i.address),k))
                    finally:
                        body[i.address]=i
                controls+=1
    print('queue',sym,len(pairs),sum(u.bytes==v.bytes for u,v in pairs),controls)
    left,l=partition(t,regions[sym],0,base)
    right,r=partition(c,regions[sym],1,0)
    if not (sum(left.values())==len(target) and sum(right.values())==len(rust)):
        raise AssertionError()
    for name in sorted(left.keys()|right.keys()):
        print('extent',sym,name,left[name],right[name],left[name]-right[name])
    if not (l==r):
        raise AssertionError()
    print("edges",sym,len(l),sum(l.values()))
    for edge in sorted(l.keys()|r.keys()):
        print('link',sym,*edge,l[edge],r[edge])
