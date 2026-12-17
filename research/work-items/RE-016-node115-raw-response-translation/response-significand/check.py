"""RE-011 static significand checks, run from repository root with -B."""
from pathlib import Path
import runpy

# Reuse the caller, exponent, power-table and Rust probe checks.
base = Path(__file__).resolve().parents[1] / "response-exponents/check.py"
ctx = runpy.run_path(str(base))
inspect, ins, imm, relocation, expect, cases, prefix = (
    ctx[k] for k in ("inspect","ins","imm","relocation","expect","cases","prefix"))
inspect([0x16ffcf0,0x1700040,0x5c51b90,0x5c50e60,0x5c52460,0x5c515f0],
        [(0x16ffdb9,0x1700032),(0x170011c,0x170014a),(0x5c51b90,0x5c51d67),
         (0x5c50e60,0x5c50f71),(0x5c5104e,0x5c510aa),(0x5c52460,0x5c525c0),
         (0x5c515f0,0x5c51878)])
assert relocation(0x170012c)==0x5c51b90
assert imm(0x5c51d26)==0x5c50e60
assert relocation(0x16fffd5)==relocation(0x5c510a4)==0x5c52460
assert imm(0x5c524b5)==imm(0x5c51c46)==imm(0x5c50f6c)==0x5c515f0
assert imm(0x16ffe81)==0x1700420
assert relocation(0x5c51841)==0x5c525c0
for site in (0x16fff0a,0x5c5252a,0x5c5177e):
    assert relocation(site)==ctx["table"]
assert imm(0x16ffe4a)==imm(0x5c5104e)==5
assert imm(0x16fff7e)==imm(0x5c51059)==13
assert imm(0x16ffdca)==imm(0x5c50e98)
assert imm(0x16ffe0e)==imm(0x5c50eee)
limit=(imm(0x16ffdca)+1)*10+imm(0x16ffe0e)
assert limit==2**64-1
# Longest representable prefix by whole decimal comparison, independently
# for the two loops. A failed integer append can be retried with a new
# digit after the decimal point. Discarded fractional digits add no scale.
def fit(digits):
    short=digits.lstrip("0")
    cut=min(20,len(short))
    if cut==20 and short[:cut]>str(limit):
        cut-=1
    return int(short[:cut] or "0"),len(short)-cut

def number(whole,fraction=None,power=0):
    value,scale=fit(whole)
    token=whole
    if fraction is not None:
        value,ignored=fit(str(value)+fraction)
        scale-=len(fraction)-ignored
        token+="."+fraction
    if power:
        token+=f"e{power:+}"
    for sign in ("","-"):
        expect(sign+token,value,max(-2**31,min(2**31-1,scale+power)))

for x in [0,1,5,2**53+1,limit//10-1,limit//10,limit//10+1,limit]:
    for length in (1,2,18,19,20,21,40,309,325,650):
        for digit in "059":
            for power in (0,-324,1,290,309,-2147483647):
                number(str(x),digit*length,power)
for i in range(-12,13):
    for length in (1,2,3,16,289,290,309,648):
        digits=str(limit+i)+"8"*length
        for fraction in (None,"0","5","6","90"):
            for power in (0,-length,300,-324,2147483647):
                number(digits,fraction,power)
for k in range(320,328):
    number("0","0"*k+"5")
for whole in ["1",str(limit+1)]:
    start=prefix+whole.encode()+b"."
    cases.append((start.hex()+"\n",f"error {len(start)} 5"))
    for c in range(256):
        if c not in b"0123456789":
            cases.append(((start+bytes([c])).hex()+"\n",f"error {len(start)} 13"))
ctx["compare"]("significand")

# Compare the two complete *target* exponent bodies. Only allow disp32
# changes to shared VAs, three distinct LEAs and two distinct error calls.
a,b=0x1700420,0x5c515f0
length=0x288
assert all((x,x+length) in ctx["bounds"] for x in (a,b))
def twins(corrupt=None):
    raw=shared=errors=0
    for pc in sorted(p for p in ins if a<=p<a+length):
        left,right=ins[pc],ins[b+pc-a]
        buf=bytearray(right.bytes)
        if corrupt==pc:
            buf[-1]^=1
        if left.bytes==buf:
            raw+=left.size
            continue
        if pc in (0x170061d,0x1700646):
            assert left.bytes[0]==buf[0]==0xe8 and imm(pc)==0x17009c0
            assert right.address+5+int.from_bytes(buf[1:],"little",signed=True)==0x5c52670
            errors+=1
            continue
        k=left.disp_offset
        assert "rip" in left.op_str and k+4==left.size==right.size
        assert int.from_bytes(left.bytes[k:],"little",signed=True)==left.disp
        assert left.bytes[:k]==buf[:k] and left.bytes[k+4:]==buf[k+4:]
        target=pc+left.size+left.disp
        other=right.address+right.size+int.from_bytes(buf[k:k+4],"little",signed=True)
        distinct={0x1700681:(0x640bdc8,0x64c20a8),0x170068e:(0x640bdc8,0x64c20a8),
                  0x170069b:(0x640c070,0x64c20d8)}
        if pc in distinct:
            assert (target,other)==distinct[pc]
            if corrupt is None:
                print("different data",hex(pc),hex(target),hex(other))
            continue
        assert target==other
        shared+=1
        if corrupt is None:
            print("shared VA",hex(pc),hex(right.address),hex(target))
    assert errors==2 and shared==9
    return raw,shared,errors

print("target twins",length,"unchanged instruction bytes, shared references, distinct calls",twins())
for site in [a,0x17005ae,0x170061d,0x1700681]:
    try:
        twins(site)
    except AssertionError:
        print("rejected byte mutation",hex(site))
    else:
        raise AssertionError(site)
