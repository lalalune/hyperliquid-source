"""Static projection of the two credit stores, MIT."""
import itertools
from pathlib import Path
import sys
from collections import Counter

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "secondary-entry"))
from replay import compare
from check import v, decode, edge

lo, hi = v.fde(0x3c1a250)
assert (lo, hi) == (0x3c1a250, 0x3c1a3eb)
body = decode(lo, hi)
for pc in (0x3c1b29b, 0x3c1b315):
    assert decode(pc, pc+5)[pc].op_str == hex(lo)
for pc in (0x3c1a3aa, 0x3c1a3d2):
    edge(body[pc], 0x64e4ea8, 0x4524e40)
for i in body.values():
    if i.mnemonic == "call" and i.op_str.startswith("0x"):
        target = int(i.op_str, 16)
        start, end = v.fde(target)
        assert start == target
        print("call",hex(i.address),hex(start),hex(end))

assert [body[lo+k].op_str for k in (0,3,23,26,29,32,220,223)] == [
    "rcx, rcx","0x3c1a39d","rbx, rcx","r14, rdx","r15, rsi","r12, rdi",
    "rdi, r13","0x3f14bc0"]
assert body[0x3c1a324].op_str == "rdx, r14"
mask = 2**64-1
counts = Counter()


def trace(a,b,key,amount,stop):
    words = {0x1008:a, 0x2000:b}
    events = []

    def finish(code):
        counts[code] += 1
        return "".join(events)+f"{code} {words[0x1008]} {words[0x2000]}"

    if not amount:
        return finish(0)
    events.append(f"L0/{key}/{a} ")
    if stop == 1:
        return finish(1)
    r = dict(rax=0x1000,rbx=amount,r14=key,r15=0x5000,r12=0x6000,rsp=0x7000)
    pc = 0x3c1a334
    carry = None
    while pc != 0x3c1a38f:
        i = body[pc]
        nxt = pc+i.size
        op = i.mnemonic
        x,*rest = i.op_str.split(", ")

        def address():
            m = next(o.mem for o in i.operands if o.type == 3)
            assert not m.index
            base = i.reg_name(m.base)
            return (nxt if base == "rip" else r[base])+m.disp

        if op == "call":
            if x.startswith("qword"):
                j = int(pc == 0x3c1a3d2)
                assert r["rsi"] == 0x6487460 and r["edi"] == 0
                events.append(f"H{j}/{words[r['rax']+(0 if j else 8)]} ")
                if stop == 2+2*j:
                    return finish(stop)
                del r["rax"]
            else:
                assert r["rdi"] == 0x7020
                if x == "0x3cd5840":
                    assert (r["rsi"],r["rdx"]) == (0x6138,0x5000)
                elif x == "0x3f171d0":
                    r["rax"] = 0x8000
                elif x == "0x3cd0da0":
                    assert r["rsi"] == 0x8000
                    events.append(f"L1/{r['rdx']}/{words[0x1008]} ")
                    if stop == 3:
                        return finish(3)
                else:
                    assert x == "0x3f14f20"
                    r["rax"] = 0x2000
        elif op in ("jmp","jb"):
            if op == "jmp" or carry:
                nxt = int(x,16)
        elif op == "lea":
            r[x] = address()
        elif op == "xor":
            assert x == rest[0]
            r[x] = 0
        else:
            y, = rest
            value = words[address()] if "[" in y else r[y] if y in r else int(y,0)
            if op == "add":
                carry = r[x]+value > mask
                r[x] = (r[x]+value)&mask
            elif op == "cmovae":
                if not carry:
                    r[x] = value
            else:
                assert op == "mov"
                if "[" in x:
                    words[address()] = value
                else:
                    r[x] = value
        pc = nxt
    return finish(0)


values = (0,1,2,2**63-1,2**63,mask-1,mask)
cases = [(w,trace(*w)) for w in itertools.product(values,values,(0,mask),values,range(5))]
print("stops",sorted(counts.items()))
for stop in range(5):
    print("double carry",stop,trace(mask,mask,mask,1,stop))
compare(q,cases,"overflow(which, *slot)?;", "*slot = u64::MAX; overflow(which, *slot)?;")
