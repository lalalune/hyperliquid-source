"""Static transfer model for both #115 drift schedulers. No native execution."""
from pathlib import Path
from collections import Counter
import runpy

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-merge-order/replay.py'))
ins, show, corrupt = (lib[k] for k in ('ins','show','corrupt'))
for f in (0x1311674,0x130f7dc,0xf3a9d8,0xf3aba0,0xf2f3cc,0xf309a4):
    lib['frame'](f)
for a,b in [(0x4f408e0,0x4f9c660),(0x4f39c10,0x4fa0780)]:
    if not (lib['lib']['destination'](ins[a+0xbe]) == b):
        raise AssertionError()
    show(a+0x20,a+0xc3)
for site,target in [(0x4e7440f,0x4f9c660),(0x4e91aef,0x4fa0780)]:
    show(site-30,site+5)
    if not (ins[site-14].op_str == 'r8d, 1'):
        raise AssertionError()
    if not (lib['lib']['destination'](ins[site]) == target):
        raise AssertionError()
lib['compare'](0x4f9c660,0x4fa0780,{0x64eb3d0:0x64eb600},ins)
for start,end in [(0xc68f,0xc6ae),(0xc72d,0xc786),(0xc9b6,0xca30),
                  (0xca47,0xcbb9),(0xcd30,0xcda1)]:
    show(0x4f90000+start,0x4f90000+end)


def verify(code, verbose=False):
    def op(x):
        return code[0x4f90000+x]

    def imm(x):
        return op(x).operands[1].imm

    for base in (0x4f408e0,0x4f39c10):
        if not ([code[base+x].mnemonic for x in (0x39,0x40,0x48)] == ['cmovb','cmovbe','jb']):
            raise AssertionError()
        if not ([code[base+x].operands[1].imm for x in (0x2c,0x33,0x44,0x74)] == [100000,100000,52,51]):
            raise AssertionError()
    for delta,dest in [(0,0x4e73cd0),(0x4120,0x4e913b0)]:
        for x in [0xc7ef,0xcb0f,0xcb81,0xcd89]:
            if not (lib['lib']['destination'](op(x+delta)) == dest):
                raise AssertionError()
    if not (op(0xca78).operands[0].mem.disp+1 == op(0xcd3d).operands[0].mem.disp):
        raise AssertionError()
    if not (op(0xca88).operands[1].mem.disp == op(0xcd35).operands[0].mem.disp):
        raise AssertionError()
    if not (op(0xca7f).mnemonic == 'jb' and op(0xca7f).operands[0].imm == 0x4f9cd35):
        raise AssertionError()
    if not (op(0xcaa3).mnemonic == 'ja' and op(0xcaad).mnemonic == 'jne'):
        raise AssertionError()
    if not (op(0xcaa7).mnemonic == 'or' and op(0xcd53).mnemonic == 'jne'):
        raise AssertionError()
    if not (op(0xc9e0).mnemonic == 'xor' and op(0xc9e8).mnemonic == 'bsr'):
        raise AssertionError()
    if not (op(0xc6a5).op_str == 'rax, -1'):
        raise AssertionError()
    for n in (51,52,64,65,128,129,256,4097,99999,100000,100001,199999,200000,200001,262144):
        cap = max(51,min(100000,n),(n+1)//2)
        shift = n.bit_length()//2
        minimum = min(64,(n+1)//2) if n<=4096 else ((1<<shift)+(n>>shift))//2
        scale = (imm(0xc692)+n-1)//n
        modes = ['uniform']
        if n>64:
            modes.append('leading')
        if n in (65,129,4097):
            modes.append('fallback')
        for mode in modes:
            mixed = mode=='leading'
            eager = n<=64 or mode=='fallback'
            # Uniform failed scans or a leading accepted natural run.
            width = 32 if eager else minimum
            rows = [(i,min(n,i+width),eager or (mixed and i==0)) for i in range(0,n,width)]
            stack, events, depths = [], [], []
            current = rows[0]
            for left,right in zip(rows,rows[1:]+[None]):
                if right:
                    x = (2*left[1]-(left[1]-left[0]))*scale
                    y = (2*left[1]+right[1]-right[0])*scale
                    if not (x < y < 1<<64):
                        raise AssertionError()
                    power = ((x^y).bit_length()-1)^imm(0xc9ec)
                    # Recompute the first separating bisection from endpoints.
                    for bit in range(63,-1,-1):
                        if ((left[0]+left[1])*scale >> bit) != ((right[0]+right[1])*scale >> bit):
                            depths.append(63-bit)
                            break
                else:
                    power = 0
                while stack and stack[-1][0] >= power:
                    _,(a,b,l) = stack.pop()
                    start,c,r = current
                    if not (start == b):
                        raise AssertionError()
                    sorted_pair = c-a>cap or bool((int(l)|int(r))&imm(0xcaaa))
                    if sorted_pair:
                        if not (min(b-a,c-b)<=cap):
                            raise AssertionError()
                        for done,length,site,mask in [(l,b-a,'L',0xcaee),(r,c-b,'R',0xcb63)]:
                            if not done:
                                if not (length<=cap):
                                    raise AssertionError()
                                events.append((site,length,imm(mask)))
                    events.append(('merge' if sorted_pair else 'defer',a,b,c))
                    current = (a,c,sorted_pair)
                if right:
                    stack.append((power,current))
                    current = right
            if not (not stack and current[:2]==(0,n)):
                raise AssertionError()
            if not current[2]:
                if not (n<=cap):
                    raise AssertionError()
                events.append(('final',n,imm(0xcd6c)))

            # Independent top-down split by first differing fixed-point bit.
            def tree(i,j):
                if j-i==1:
                    return []
                k = min(range(i,j-1),key=depths.__getitem__)
                return tree(i,k+1)+tree(k+1,j)+[(rows[i][0],rows[k][1],rows[j-1][1])]

            if not ([e[1:] for e in events if len(e)==4] == tree(0,len(rows))):
                raise AssertionError()
            calls = []
            for e in events:
                if len(e)==3:
                    site,length,mask = e
                    budget = (((length.bit_length()-1)^imm(0xcae7))*2)^mask
                    if not (budget == 2*(length.bit_length()-1)):
                        raise AssertionError()
                    calls.append((site,length,budget))
            # Already sorted input rows must never be sent to a deferred sort.
            accepted = sum(b-a for a,b,done in rows if done)
            if not (accepted + sum(c[1] for c in calls) == n):
                raise AssertionError()
            if eager:
                if not (not calls and all(e[0]=='merge' for e in events)):
                    raise AssertionError()
            if not eager and not mixed:
                if not (sum(c[1] for c in calls)==n):
                    raise AssertionError()
                if not ((calls[0][0]=='final') == (n<=100000)):
                    raise AssertionError()
            if verbose:
                print(n,cap,mode,len(rows),
                      dict(Counter(e[0] for e in events)),calls)


verify(ins,True)
corrupt(verify,0x4f9ca7f,'0f82b0020000','0f86b0020000')
corrupt(verify,0x4f9caa3,'771b','731b')
corrupt(verify,0x4f9caaa,'83e101','83e100')
corrupt(verify,0x4f9caee,'4183f07e','4183f07c')
corrupt(verify,0x4f9ca78,'38943ca5000000','38943ca6000000')
