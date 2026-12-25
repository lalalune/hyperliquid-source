"""Static RE-004 #3908 date helper and synthetic Rust comparison."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
import subprocess as sp
import tempfile
import capstone

packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
digest = sha256(b).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", digest, capstone.__version__, sp.check_output(["rustc","-V"], text=True).strip())
for opt, token in [("-wf","pc=00000000016290d0"), ("-rW","00000000064e0aa0 ")]:
    line, = (s for s in sp.check_output(["readelf",opt,target],text=True).splitlines() if token in s)
    print(line)
    assert line.endswith("16292fc" if opt == "-wf" else "16290d0")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
def decode(lo, end):
    ins = list(md.disasm(b[lo-4096:end-4096],lo))
    assert sum(i.size for i in ins) == end-lo
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return {i.address:i for i in ins}

def ref(i):
    return i.address+i.size+i.disp

for va in (0x2c73afa,0x5488526,0x548b666):
    site = decode(va,va+8)
    assert site[va].mnemonic == "call" and ref(site[va]) == 0x64e0aa0
    assert site[va+6].op_str == "eax, eax"

ops = decode(0x16290d0,0x16292fc)
a, f = ref(ops[0x1629143]), ref(ops[0x1629269])
assert (a,f) == (0x46bcaa,0x46be3b)
leaps, flags = b[a:a+401], b[f:f+400]
print(hex(a), leaps.hex())
print(hex(f), flags.hex())
starts = [365*y+v for y,v in enumerate(leaps)]
period = starts[-1]
assert period == ops[0x162917f].operands[-1].imm == 146097
assert all((starts[i+1]-starts[i]) == 366-(v>>3) for i,v in enumerate(flags))
def allowed(y):
    return (y+ops[0x1629259].operands[-1].imm)&0xffffffff >= ops[0x162925f].operands[-1].imm&0xffffffff
assert [allowed(y) for y in (-262144,-262143,262142,262143)] == [False,True,True,False]

def pack(index, table=flags):
    cycle, rem = divmod(index, period)
    y = bisect_right(starts,rem)-1
    year = cycle*400+y
    if not allowed(year):
        return 0
    return ((year<<13) | ((rem-starts[y]+1)<<4) | table[y]) & 0xffffffff

def vectors():
    for day in range(period):
        yield day, -period
        yield day, -1
        yield day, 1
    for year in (-262143,-262142,-400,-1,0,399,400,262141,262142):
        base = year//400*period + starts[year%400]
        for delta in (-2**31,-period,-366,-365,-30,-2,-1,0,1,365,366,period,2**31-1):
            yield base,delta

cases = list(vectors())
inputs = "".join(f"{pack(i)} {d}\n" for i,d in cases)
expected = [pack(i+d) for i,d in cases]
mutated = bytearray(flags)
mutated[0] ^= 1
errors = sum(pack(i+d,mutated)!=v for (i,d),v in zip(cases,expected))
assert errors and expected.count(0)
print("cases",len(cases),"refusals",expected.count(0),"flag corruption differences",errors)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,packet/"check.rs","-o",exe],check=True)
        result = sp.check_output([exe],input=inputs,text=True)
        actual = list(map(int,result.splitlines()))
        assert len(expected) == len(actual)
        for case,want,got in zip(cases,expected,actual):
            assert want == got,(case,want,got)
        print("opt",opt,"matched",len(actual),"queue assertions passed",sha256(result.encode()).hexdigest())
