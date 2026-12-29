"""Root, cached locked packages, only independently authored Rust executes."""
import contextlib
import io
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(here.parent/"seeded-entry-i3918/replay.py"))
clean = lambda s: "\n".join(x.rstrip() for x in s.splitlines())+"\n"
assert clean(log.getvalue()) == (here.parent/"seeded-entry-i3918/offline.log").read_text(encoding="utf-8")
print("seeded entry replay identical")
r = prior["r"]
start = 0x29710e0
with contextlib.redirect_stdout(io.StringIO()) as log:
    body = r["target"](start,0x29712bc,[(0x296eb7e,start),(0x296f08f,start)])
print(clean(log.getvalue()),end="")
print("caller",hex(start),len(body),r["digest"](body))
image = r["B"].read_bytes()
assert r["digest"](image)==r["pin"]
got = 0x297119c + int.from_bytes(body[0x2971198-start:0x297119c-start],"little",signed=True)
assert got==0x64e6d68
rel, = [x for x in prior["rels"] if x.startswith(f"{got:016x} ")]
assert "RELATIVE" in rel and rel.endswith("5be3400")
print(rel)
line, = [x for x in prior["frames"] if "pc=0000000005be3400..0000000005be3b49" in x]
print(line)
print(clean(r["run"]("objdump","-d","-Mintel","--start-address=0x5be3414",
                  "--stop-address=0x5be3427",r["B"])),end="")
table=0x5be341e+int.from_bytes(image[0x5be241a:0x5be241e],"little",signed=True)
entry=image[table+40:table+44]
assert table==0x942248 and table+int.from_bytes(entry,"little",signed=True)==0x5be372b
print(hex(table+40),entry.hex(),"-> 0x5be372b")
def decode(b):
    def imm(end):
        return b[end-start-1]
    stride, stop, spec = imm(0x2971165),imm(0x29711a7),imm(0x29711b0)
    assert (stride,stop,spec)==(88,12,3)
    assert imm(0x297118a)==imm(0x2971201)==stride
    assert imm(0x2971192)==imm(0x29711fd)==256-stride
    return stride,stop,spec
stride,stop,gate=decode(body)
for end in (0x2971165,0x29711a7,0x29711b0,0x297118a,0x2971201,0x2971192,0x29711fd):
    bad=bytearray(body)
    bad[end-start-1]^=1
    try:
        decode(bad)
    except AssertionError:
        print("rejected immediate",hex(end-1))
    else:
        raise AssertionError(end)

# Derive visits from signed byte offsets and the caller's remaining-byte counter.
cases=bytearray()
for length in range(17):
    for cutoff in range(19):
        for marker in range(17):
            for spec in (0,2,3,255):
                for fault in (0,1):
                    visits=[]
                    left=(cutoff-length)*stride
                    ptr=(length-1)*stride
                    while left<0:
                        index=ptr//stride
                        tag=stop if index==marker else (8 if index%4==2 else 10)
                        if tag==stop:
                            break
                        visits.append(index)
                        if tag==8 and fault:
                            break
                        ptr-=stride
                        left+=stride
                    cases.extend([length,cutoff,marker,spec,fault,min(length,cutoff),
                                  int(spec>=gate),len(visits),*visits,*([255]*(16-len(visits)))])
print("cases",len(cases)//24,r["digest"](cases))
for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d=Path(tmp)
        (d/"cases").write_bytes(cases)
        harness=d/"trial.rs"
        harness.write_bytes((here/"differential.rs").read_bytes())
        prior["build"](d,harness,[
            ("removed.iter().rev()", "removed.iter()"),
            ("raw[0] == 12", "raw[0] == 13"),
            ("self.spec >= 3","self.spec > 3"),
            ("self.length = cutoff;","self.length = cutoff + 1;"),
            ("self.records[cutoff..self.length]", "self.records[0..self.length]")])
