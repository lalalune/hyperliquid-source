"""RE-001. Compare the two acyclic work cleanups including landing pads. MIT."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
from collections import Counter
import struct


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


WORK = 0x5a5b3b0
FREE,WRITE,HEAD,BODY = 0x64df4a0,0x5a59590,0x5a47120,0x5a462f0
ROWS,OPT,STREAM,LINKS = 0x5b50990,0x5a55ef0,0x5a50650,0x5a4dd90
WRITER,LEFT,RIGHT,PEER = 0x64e7208,0x64e7258,0x64e7260,0x64e6f40
CLEAN,RESUME = 0x64df4c0,0x63f0a50
CAPTURES = [WRITER,STREAM,LEFT,RIGHT]
OBJECT = ([WRITE,FREE,ROWS,FREE,HEAD]+CAPTURES+[BODY,FREE,FREE]+CAPTURES+
          [PEER,FREE,FREE,OPT,RIGHT,CLEAN,FREE,FREE,WRITER,STREAM,LINKS,
           STREAM,RIGHT,CLEAN,STREAM,LINKS,LINKS,PEER,RESUME,CLEAN])


def sites(tab):
    # This LSDA form has a one-byte type table offset and ULEB call sites.
    assert tab[:2]==b'\xff\x9b' and tab[3]==1 and tab[2]<128
    end = 5+tab[4]
    assert tab[4]<128 and tab[end:]==b'\x7f'+bytes(len(tab)-end-1) and 3+tab[2]<=len(tab)
    j = 5

    def number():
        nonlocal j
        x = 0
        for shift in range(0,21,7):
            assert j<end
            v = tab[j]
            j += 1
            x |= (v&127)<<shift
            if v<128:
                return x
        raise ValueError('bad ULEB')

    result = []
    while j<end:
        a,n,d,k = (number() for _ in range(4))
        assert k in (0,1) and n and (not result or a>=result[-1][1])
        result.append((a,a+n,d,k))
    return result


def decode(text,tab,refs=None):
    decoder = Cs(CS_ARCH_X86,CS_MODE_64)
    decoder.detail = True
    ins = {x.address:x for x in decoder.disasm(text,0)}
    assert sum(x.size for x in ins.values())==len(text)
    table = sites(tab)
    edges = {}
    seen = {}
    for pc,x in ins.items():
        after = pc+x.size
        if x.mnemonic=='call' or (x.mnemonic=='jmp' and x.operands[0].type!=X86_OP_IMM):
            field = after-4
            d = refs[field] if refs is not None else WORK+after+struct.unpack_from('<i',text,field)[0]
            seen[field] = d
            pad,action = next(((p,k) for lo,hi,p,k in table if lo<=pc<hi),(0,0))
            succ = [] if x.mnemonic=='jmp' or d in (CLEAN,RESUME) else [after]
            if pad:
                succ.append(pad)
            edges[pc] = (('external',x.mnemonic,bytes(x.bytes[:-4]).hex(),d,action),succ)
        elif x.mnemonic.startswith('j'):
            dst = x.operands[0].imm
            edges[pc] = ((x.mnemonic,),[dst] if x.mnemonic=='jmp' else [dst,after])
        else:
            edges[pc] = ((bytes(x.bytes).hex(),),[] if x.mnemonic=='ret' else [after])
    if refs is not None:
        assert seen==refs
    assert _strict_all(v in edges for _,targets in edges.values() for v in targets)
    return edges,seen,table


def walk(left,right):
    # Ignore internal unconditional transfers, following their destinations.
    # The node carries a clear offset in r14d across the final buffer free.
    # Require that value to reach exactly the matching indexed store.
    todo = [(0,0,None)]
    visited,used,matched = set(),[set(),set()],[]
    while todo:
        a,b,index = state = todo.pop()
        if state in visited:
            continue
        visited.add(state)
        used[0].add(a)
        used[1].add(b)
        x,xs = left[a]
        y,ys = right[b]
        if x==('jmp',):
            todo.append((xs[0],b,index))
            continue
        if y==('jmp',):
            todo.append((a,ys[0],index))
            continue
        if y in [('41be41010000',),('41bec1010000',)]:
            assert index is None
            todo.append((a,ys[0],int.from_bytes(bytes.fromhex(y[0])[2:],'little')))
            continue
        if y==('42c6043300',):
            assert index in (0x141,0x1c1)
            y = ('c683'+struct.pack('<I',index).hex()+'00',)
            index = None
        elif index is not None:
            assert y in [('31c0',),('483b8370010000',),('jo',),('4c8dbb70010000',),
                         ('4c89ff',),('498b07',),('4885c0',),('je',),('488bbb78010000',),
                         ('4869f090010000',),('4885f6',),('488bbbe0010000',),('31d2',)] or (
                         y[0]=='external' and y[3] in (ROWS,FREE))
        assert x==y and len(xs)==len(ys),(hex(a),hex(b),x,y,xs,ys)
        matched.append([a,b])
        for n,(u,v) in enumerate(zip(xs,ys,strict=True)):
            # Exceptional transfer from the rows call saves the exception
            # pointer over r14 immediately.
            if index is not None and x[0]=='external' and n==1:
                assert right[v][0]==('4989c6',)
                todo.append((u,v,None))
            else:
                todo.append((u,v,index))
    assert used==[set(left),set(right)],(set(left)-used[0],set(right)-used[1])
    return sorted(matched)
