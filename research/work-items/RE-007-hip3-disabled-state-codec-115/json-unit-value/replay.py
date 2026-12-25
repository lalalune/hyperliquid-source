"""Bounded static CFG model. Only the independently compiled Rust probe runs."""
from collections import Counter
import hashlib
from pathlib import Path
import subprocess as sp
import sys

import capstone as cs

sys.path.insert(0, "tools")
import hip3_disabled_state_codec_115 as h

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == h.SHA115
img = h.Image(data)
fde = {f["start"]: f["end"] for f in h.fde_extents.fde_extents(data)[1]}
print("RE-010 #3920 Linux x86-64", h.SHA115, "capstone", cs.__version__)
print(sp.check_output(["rustc","--version"],text=True).strip())
from struct import unpack
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def body(a):
    raw = img.read(a, fde[a]-a)
    ins = {i.address: i for i in md.disasm(raw, a)}
    assert sum(i.size for i in ins.values()) == len(raw)
    print("FDE", hex(a), hex(fde[a]), hashlib.sha256(raw).hexdigest())
    for i in ins.values():
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    return ins

def table(code, at):
    i = code[at]
    base = at+i.size+i.disp
    raw = img.read(base,20)
    targets = [base+x for x in unpack("<5i",raw)]
    assert all(t in code for t in targets)
    print("table",hex(base),raw.hex(),list(map(hex,targets)))
    return targets

def compare(cases, expected, probe, name):
    work = Path("work") / name
    work.mkdir(parents=True, exist_ok=True)
    src = Path("src/node115-hip3-disabled-state-codec/src/lib.rs")
    print("source",hashlib.sha256(src.read_bytes()).hexdigest())
    for opt in ("0","3"):
        flags = ["rustc","--edition=2021","-Copt-level="+opt]
        lib = work/"libcodec.rlib"
        sp.run(flags+["--crate-name=codec","--crate-type=rlib",src,"-o",lib],check=True)
        sp.run(flags+[probe,"--extern",f"codec={lib}","-o",work/"probe"],check=True)
        got = sp.check_output([work/"probe"],input="".join(x+"\n" for x in cases),text=True).splitlines()
        assert len(got)==len(expected)
        for x,y,z in zip(cases,expected,got):
            assert y==z,(x,y,z)
        print("opt",opt,"matches",len(got),"of",len(expected))

def unit(a, outer, key, lea):
    caller = body(outer)
    assert any(i.mnemonic=="call" and i.op_str==hex(key) for i in caller.values())
    targets = table(caller,lea)
    for t in targets[:4]:
        call = caller[t+caller[t].size]
        assert call.mnemonic=="call" and call.op_str==hex(a)
    assert caller[targets[4]+caller[targets[4]].size].mnemonic!="call"
    code = body(a)
    def imm(off):
        return code[a+off].operands[-1].imm
    for off in (0x62,0xe2,0x107,0x112):
        print("callee",hex(imm(off)),hex(fde[imm(off)]))
    assert [imm(k)-a for k in (0x8c,0xa0,0xb8)]==[0xd4]*3
    assert [imm(k)-a for k in (0x9b,0xb3,0xca)]==[0xed]*3
    assert [code[a+k].op_str for k in (0x85,0x93,0xab,0xc3)]==[
        "qword ptr [rdi + 0x28], "+r for r in ("rsi","rax","rsi","rax")]
    literal = bytes(imm(k) for k in (0x6d,0x97,0xaf,0xc7))
    def model(x, lit=literal, mask=imm(0x20), consume=1):
        n=0
        while n<len(x) and x[n]<=imm(0x30) and mask>>x[n]&1:
            n+=1
        if n==len(x):
            return f"{imm(0x54)} {n}"
        if x[n]!=lit[0]:
            return f"-1 {n}"
        for j in range(1,4):
            if n+j==len(x):
                return f"{imm(0xd4)} {n+j}"
            if x[n+j]!=lit[j]:
                return f"{imm(0xed)} {n+j+consume}"
        return f"0 {n+4}"
    return model

if __name__=="__main__":
    xs=[b"null"[:n] for n in range(5)]+[b" \t\r\n",b" \t\r\nnull }"]
    for i in range(256):
        xs.append(bytes([i])+b"null}")
        for j in range(4):
            xs.append(b" null}"[:j+1]+bytes([i])+b"null}"[j+1:])
    for args in [(0x1e3e7c0,0x2bc44a0,0x1df0260,0x2bc4580),
                 (0x3fd2750,0x44a0eb0,0x3f7d8b0,0x44a0f9b)]:
        model=unit(*args)
        expected=list(map(model,xs))
        print(Counter(y.split()[0] for y in expected))
        for change in [dict(mask=0x100002400),dict(lit=b"nulL"),dict(consume=0)]:
            count=sum(model(x,**change)!=y for x,y in zip(xs,expected))
            assert count
            print(change,count)
        compare([x.hex() for x in xs],expected,Path(__file__).with_name("probe.rs"),"mdunit")
