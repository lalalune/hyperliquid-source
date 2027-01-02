"""Static row transfer and ordering analysis, ELF VAs in hex."""
from itertools import product
from pathlib import Path
import runpy
import struct

net = runpy.run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-four-row/replay.py'))
lib = net['lib']
ins, frame, show, corrupt, rip, slots = (lib[k] for k in 'ins frame show corrupt rip slots'.split())
elf = lib['lib']['elf']
frame(0xcc3548)
frame(0xca6ed8+0x1c22c)
show(0x53f13cd,0x53f199b)
show(0x1686060,0x168607d)
show(0x1680e80,0x1680eac)
for site, target in [(0x53f196b,0x1686060),(0x1686077,0x1680e80),(0x1680ea6,None)]:
    ptr = rip(ins[site])
    print('RELATIVE',hex(site),hex(ptr),hex(slots[ptr]))
    if not (target is None or slots[ptr] == target):
        raise AssertionError()
loc = rip(ins[0x168606b])
raw = elf[loc-8192:loc-8192+24]
_,size,line,col = struct.unpack('<QQII',raw)
print('location',hex(loc),raw.hex(),hex(slots[loc]),elf[slots[loc]:slots[loc]+size],line,col)
if not ((size,line,col)==(95,860,5)):
    raise AssertionError()
msg = rip(ins[0x1686064])
tag = ins[0x1686072].operands[1].imm
print('diagnostic',hex(msg),tag,elf[msg:msg+(tag>>1)])


def comparisons(code):
    for load,reg,sites in [(0x145d,'r15',[0x1509,0x159e]),
                           (0x17cb,'r14',[0x17d2]),
                           (0x17cb,'r8',[0x1846])]:
        op = code[0x53f0000+load]
        if not (rip(op) == 0x64dfb50):
            raise AssertionError()
        if reg == 'r8':
            if not (code[0x53f17d5].op_str == 'r8, r14'):
                raise AssertionError()
        else:
            if not (op.op_str.startswith(reg+', ')):
                raise AssertionError()
        for site in sites:
            call = code[0x53f0000+site]
            if not (call.mnemonic == 'call' and call.op_str == reg):
                raise AssertionError()
    for site in (0x53f16af,0x53f1759):
        if not (code[site].mnemonic == 'call' and rip(code[site]) == 0x64dfb50):
            raise AssertionError()
    for site in (0x1504,0x1596,0x16aa,0x174f,0x17c0,0x1836):
        op = code[0x53f0000+site]
        if not (op.mnemonic == 'mov' and op.op_str == 'edx, 0x14'):
            raise AssertionError()


def transfers(code):
    # Normalize each block's base registers to make the input start at 0
    # and output start at 800. Check every store against load provenance.
    for start,end,bases in [
        (0x13d2,0x13f8,dict(rcx=0,rbx=800)),
        (0x1403,0x1433,dict(rcx=-320,rbx=480,rax=320)),
        (0x14cc,0x14fc,dict(rax=-400,rbx=400,rbp=400)),
        (0x1515,0x1545,dict(rbp=0,rsp=736)),
        (0x1473,0x14a3,dict(rsp=-64,rbp=800)),
        (0x1668,0x16a2,dict(rax=-400,r14=400,r15=400)),
        (0x16c3,0x16f7,dict(r15=0,rsp=736)),
        (0x1603,0x1637,dict(rsp=-64,r15=800)),
        (0x17e9,0x1819,dict(rdx=0,r12=800)),
        (0x1857,0x1888,dict(rdx=0,r13=800)),
        (0x1909,0x1939,dict(rdi=0,r12=800)),
        (0x1550,0x1581,dict(rbx=-240,rbp=320)),
        (0x1700,0x173b,dict(r15=-240,r13=320)),
    ]:
        out = 80 if start in (0x1550,0x1700) else 800
        regs, stores = {}, []
        def address(t):
            base,index,scale,disp = t
            return bases[base]+(bases[index]*scale if index else 0)+disp
        for m,w,(d,s) in net['block'](code,0x53f0000+start,0x53f0000+end):
            if m == 'mov':
                if not (d == 'rdx' and s == ('rsp','',1,32)):
                    raise AssertionError()
                continue
            if not (m in ('movaps','movups') and w==16):
                raise AssertionError()
            if isinstance(d,str):
                regs[d] = address(s)
            else:
                stores.append((address(d)-out,regs[s]))
        if not (sorted(stores)==[(i,i) for i in range(0,80,16)]):
            raise AssertionError()


def trial(code,keys,broken=False):
    n = len(keys)
    h = n//2
    seed = 4 if n>=8 else 1
    def half(base,end,first,again):
        rows = sorted(range(base,base+seed),key=keys.__getitem__)
        for i in range(base+seed,end):
            j = len(rows)
            while j:
                neg = keys[i]<keys[rows[j-1]]
                branch = code[first if j==len(rows) else again].mnemonic
                taken = {'js':neg,'jns':not neg}[branch]
                if taken == (j==len(rows)):
                    break
                j -= 1
            rows.insert(j,i)
        if not (rows == sorted(range(base,end),key=keys.__getitem__)):
            raise AssertionError()
        return rows
    scratch = half(0,h,0x53f150e,0x53f15a7)+half(h,n,0x53f16b7,0x53f1769)
    a,b,c,d = 0,h,h,n
    out = [None]*n
    def select(site,negative):
        return {'cmovns':not negative,'cmovs':negative}[code[site].mnemonic]
    for j in range(h):
        neg = keys[scratch[c]] < keys[scratch[a]]
        out[j] = scratch[a if select(0x53f17e2,neg) else c]
        a += not neg
        c += neg
        neg = keys[scratch[d-1]] < keys[scratch[b-1]]
        if broken:
            neg = True
        out[n-1-j] = scratch[d-1 if select(0x53f1853,neg) else b-1]
        d -= not neg
        b -= neg
    if n%2:
        left = a < b
        take = {'cmovb':left,'cmovae':not left}[code[0x53f1905].mnemonic]
        out[h] = scratch[a if take else c]
        a += left
        c += not left
    if broken:
        if not (a!=b or c!=d):
            raise AssertionError()
        print('inconsistent signs, cursor pairs',a,b,c,d)
        return
    if not (a==b and c==d):
        raise AssertionError()
    if not (out == sorted(range(n),key=keys.__getitem__)):
        raise AssertionError()


def check(code,verbose=False):
    comparisons(code)
    transfers(code)
    for n in range(2,33):
        cases = list(product(range(2),repeat=n)) if n<=10 else []
        cases.extend([list(range(n)),list(reversed(range(n))),[0]*n,
                      [i%3 for i in range(n)],[(n-i)%5 for i in range(n)],
                      [int(i<n//2) for i in range(n)]])
        for keys in cases:
            trial(code,keys)
        if verbose:
            print('length',n,'cases',len(cases))
    if verbose:
        trial(code,[0]*8,True)


check(ins,True)
for a,x,y in [(0x17c0,'ba14000000','ba13000000'),(0x150e,'7993','7893'),(0x1769,'7895','7995'),
              (0x1706,'430f11442f40','430f11442f30'),
              (0x17e2,'490f49d7','490f48d7'),(0x1853,'480f49d3','480f48d3'),
              (0x1905,'490f42ff','490f43ff')]:
    corrupt(check,0x53f0000+a,x,y)
