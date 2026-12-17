"""RE-004 #3913. Static compact entry and default through row movement. MIT."""
from pathlib import Path
import sys, subprocess
from collections import Counter
q = Path(__file__).resolve().parent
sys.path[:0] = [str(q.parent/"secondary-entry"),"tools"]
from replay import compare
from check import v, decode
import fees_credit_caller_115 as x

m = x.Machine(x.Image(v.b))
r,mem = m.regs,m.memory
ins,cache,counts = {},{},Counter()
calls = [(0x3c10f86,0x3cd6230,0x3f18230,0x4548860,0x3cd63de),
         (0x3c110c7,0x3cd2dd0,0x3f163b0,0x4545c00,0x3cd2f7e)]
for pc,a,b,c,stop in calls:
    assert v.fde(pc)==(0x3c10000,0x3c1128e)
    site = decode(pc,pc+13)
    assert [site[t].operands[0].imm for t in (pc,pc+8)] == [a,b]
    for addr in (a,b,c,0x4551c20,0x4574dc0):
        if addr not in ins:
            lo,hi = v.fde(addr)
            assert lo == addr
            print("FDE",hex(lo),hex(hi))
            ins.update(decode(lo,hi))
slot = 0x64df568
line, = [s for s in subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True).splitlines()
         if s.startswith(f"{slot:016x} ")]
print(line)
assert "memmove@" in line
def run(pc,stop=0):
    m.push(0)
    for _ in range(1500):
        if not pc or pc == stop:
            return pc
        i = ins[pc]
        counts[pc] += 1
        nxt = pc+i.size
        if i.mnemonic=="call" and i.op_str.startswith("0x"):
            m.push(nxt)
            pc=i.operands[0].imm
            continue
        if "rip" in i.op_str:
            assert nxt+i.disp == slot
            if i.mnemonic=="mov":
                r[getattr(x,i.op_str.split(",")[0].upper())] = slot
                pc=nxt
                continue
        if i.mnemonic=="call" or (i.mnemonic=="jmp" and not i.op_str.startswith("0x")):
            if "rip" not in i.op_str:
                assert r[getattr(x,i.op_str.upper())]==slot
            dst,src,n=r[x.RDI],r[x.RSI],r[x.RDX]
            mem.put_bytes(dst,mem.bytes_at(src,n))
            for reg in x.VOLATILE+(x.RDX,):
                r[reg]=x.POISON
            r[x.RAX]=dst
            pc=nxt if i.mnemonic=="call" else m.pop()
            continue
        if pc not in cache:
            cache[pc]=x.decode(m.read_code,pc)
            assert cache[pc].next==nxt
        pc=m.step(cache[pc])
    raise AssertionError("runaway")

def put(p,*vs):
    for j,val in enumerate(vs):
        mem.write(p+j*8,8,val)

table=x.HEAP_BASE
out=table+64
data=table+256
mask=(1<<32)-1

def case(route,cap,h,n,key):
    _,a,b,_,stop=route
    r[:]=[x.POISON]*16
    r[x.RSP]=x.STACK_TOP-512
    mem.reset(2048)
    put(table,cap,data,h,n)
    keys=[(j-n//2)*4 & mask for j in range(n)]
    for j,k in enumerate(keys):
        put(data+24*((j+h)%cap),k,j+1,j+1000)
    r[x.RDI],r[x.RSI],r[x.RDX]=out,table,key
    # Save logical search result before promotion moves the original deque.
    r[x.RDI],r[x.RSI]=table,out
    put(out,key)
    assert run(0x4551c20)==0
    miss,index=r[x.RAX],r[x.RDX]
    result=f"{'Err' if miss else 'Ok'}({index})"
    r[x.RDI],r[x.RSI],r[x.RDX]=out,table,key
    if run(a,stop):
        assert miss and n==64
        old=r[x.RSI]
        assert [mem.read(old+8*i,8) for i in range(4)]==[cap,data,h,n]
    else:
        assert mem.read(out,8)==1-miss and mem.read(out+24,8)==index
        r[x.RDI]=out
        assert run(b)==0
        h,n=mem.read(table+16,8),mem.read(table+24,8)
        addr=r[x.RAX]
        assert addr==data+24*((h+index)%cap)+8 and mem.read(addr-8,4)==key
        put(addr+8,mem.read(addr+8,8)+7)
    result+=f" {min(n,cap-h)}"
    for j in range(n):
        p=data+24*((h+j)%cap)
        k=mem.read(p,4)
        result+=f" {k-(k>>31<<32)} {mem.read(p+8,8)} {mem.read(p+16,8)}"
    return result,keys

if __name__=="__main__":
    cases=[]
    for n in (0,1,2,3,7,16,31,32,63,64):
        cap=n+3
        for h in sorted({0,1,cap//2,cap-1}):
            for key in sorted({0,1,mask,1<<31,mask>>1,*[(j-n//2)*4&mask for j in range(n+1)],
                               *[((j-n//2)*4-1)&mask for j in range(n+1)]}):
                result,keys=case(calls[0],cap,h,n,key)
                assert case(calls[1],cap,h,n,key)==(result,keys)
                cases.append(((cap,h,n,key,*keys),result))
    for pc in (0x4551c20,0x4551c90,0x4551d10,0x4548860,0x4545c00,0x4574dc0,0x3cd63a6,0x3cd2f46):
        print(hex(pc),counts[pc])
        assert counts[pc]
    for w,e in cases[::413]:
        print(w[:4],e)
    compare(q,cases,"row.key.cmp(key)","(row.key as u32).cmp(&(*key as u32))")
    compare(q,cases,"rows.len() >= 64","rows.len() > 64")
    compare(q,cases,"VolumeRow { key, words: [0; 2] }","VolumeRow { key, words: [1; 2] }")
