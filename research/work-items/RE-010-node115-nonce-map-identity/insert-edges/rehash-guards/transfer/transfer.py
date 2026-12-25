"""RE-010 nonce table growth: follow each occupied index to its new bucket."""
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"relocate"))
from loop import cold, decode, edges, r, reserve, show

EXITS = {0x2f844:0x3ee15c5, 0x2f853:0x3ee15d4, 0x2f85c:0x3ee15dd,
         0x2f830:0x3ee15b3, 0x2f827:0x3ee15bc, 0x2f871:0x3ee15f2,
         0x2f880:0x3ee1601}
REG = dict(r10="r8", r9="rsi", ebp="r9d", rbp="r9", rdi="r10", dil="r10b",
           edx="r11d", rdx="r11", rcx="rbp", r8d="edx", r11="rdi")


def transfer(a,b,report=False):
    left = decode(0x2f620,a)
    right = decode(0x3ee1390,b)
    # Probe retains the old base in rsi. Target reloads it before copying.
    reload = right.pop(0x3ee148f)
    assert (reload.mnemonic,reload.op_str) == ("mov","rdx, qword ptr [rbx]")
    if report:
        print("extra reload",hex(reload.address),reload.bytes.hex(),reload.op_str)
    pairs = dict(zip(left,right,strict=True))
    seen = set()
    for p,q in pairs.items():
        x,y = left[p],right[q]
        if report:
            show(x,y)
        if x.mnemonic.startswith("j"):
            u,w = int(x.op_str,16),int(y.op_str,16)
            assert x.mnemonic == y.mnemonic and w == EXITS.get(u,pairs.get(u))
            if u in EXITS:
                seen.add(u)
            continue
        if x.mnemonic == "nop":
            assert y.mnemonic == "nop"
            continue
        if 0x2f667 <= p < 0x2f679:
            continue
        if p in (0x2f68c,0x2f72e):
            assert (x.mnemonic,x.op_str,y.mnemonic,y.op_str) == {
                0x2f68c:("dec","qword ptr [rsp + 8]","dec","rcx"),
                0x2f72e:("cmp","qword ptr [rsp + 8], 0","test","rcx, rcx")}[p]
            continue
        def mapped(m):
            key = m.group()
            if key in ("edx","rdx") and not 0x2f69d <= p < 0x2f6d0:
                return key
            if key == "rsi" and p == 0x2f726:
                return "rdx"
            return REG.get(key,key)
        assert x.mnemonic == y.mnemonic and re.sub(r"\b\w+\b",mapped,x.op_str) == y.op_str
    assert seen == set(EXITS)
    # Distinct schedules for old_control - 8 * old_index - 8.
    for code,start,end,expected in [
        (left,0x2f667,0x2f679,["lea rax, [rbp*8]","mov rdx, rsi","sub rdx, rax",
                              "mov rax, qword ptr [rdx - 8]"]),
        (right,0x3ee13d6,0x3ee13e8,["mov rax, qword ptr [rbx]","lea rdx, [r9*8]",
                                    "sub rax, rdx","mov rax, qword ptr [rax - 8]"])]:
        assert [i.mnemonic+" "+i.op_str for p,i in code.items() if start<=p<end] == expected


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    assert s == 0x2f160
    left,right = decode(s,a),decode(v,b)
    fields = {s+i:rest for i,*rest in r.fields(e,s,len(a))}
    assert not any(0x2f5e3 <= p < 0x2f73a for p in fields)
    for code,lo,hi in [(left,0x2f5e3,0x2f620),(right,0x3ee1364,0x3ee1390)]:
        for p,i in code.items():
            if lo<=p<hi:
                print(hex(p),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    x,y = e.read(0x2f620,0x11a),t.read(0x3ee1390,0x119)
    transfer(x,y,True)
    for p,q in EXITS.items():
        cold(e,t,f,left,right,fields,p,q)
    rejected = branches = 0
    for side,data,start in [(0,x,0x2f620),(1,y,0x3ee1390)]:
        for p,i in decode(start,data).items():
            if i.mnemonic == "nop":
                continue
            if i.mnemonic.startswith("j"):
                changed = bytearray(data)
                changed[p-start+i.size-1] ^= 1
                try:
                    transfer(x,bytes(changed)) if side else transfer(bytes(changed),y)
                except AssertionError:
                    branches += 1
                else:
                    raise AssertionError(hex(p))
            # Replace each non-padding instruction with same-length NOPs.
            pos = p-start
            bad = data[:pos]+b"\x90"*i.size+data[pos+i.size:]
            try:
                transfer(x,bad) if side else transfer(bad,y)
            except (AssertionError,ValueError,KeyError):
                rejected += 1
            else:
                raise AssertionError(hex(p))
    print("lengths",len(x),len(y),"instruction deletions rejected",rejected)
    print("branch displacement changes rejected",branches)
    for signs in range(65536):
        bits = (~signs)&0xffffffff
        occupied = []
        while bits&65535:
            occupied.append((bits&-bits).bit_length()-1)
            bits &= bits-1
        assert occupied == [i for i in range(16) if not signs>>i&1]
    print("all 65536 initial sign masks checked")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(*(r.build(Path(tmp)/n) for n in ("one","two")),inspect)
