"""Read #115 statically. Only execute the rebuilt offline server probe."""
import json
import runpy
import subprocess as sp
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parents[1]/"RE-016-node115-raw-response-translation/response-result-selection/check.py"))
inspect, imm, ins, read, sha = (base[k] for k in ("inspect","imm","ins","read","sha"))
inspect([0x16b3dd0,0x173f540,0x17024e0,0x173eb20,0x173d560,0x1705180,
         0x17027d0,0x173dec0,0x1767c80],
        [(0x16b3ebc,0x16b3ed4),(0x16b3f0a,0x16b3f1c),(0x16b3f8c,0x16b4004),
         (0x16b4465,0x16b451e),(0x16b4223,0x16b4329),(0x173f551,0x173f5bb),
         (0x173f7f8,0x173f85c),(0x17024ee,0x1702532),(0x1702550,0x1702571),
         (0x17025cc,0x17025d6),(0x1702602,0x1702630),(0x173eb2b,0x173eb91),
         (0x173ebc0,0x173ebca),(0x173d583,0x173d5d2),(0x173d743,0x173d78d),
         (0x1705191,0x17051a3),(0x170523f,0x170524d),(0x1702830,0x1702879),
         (0x170294d,0x170297d),(0x173df32,0x173df56),(0x1767cbf,0x1767d50)])
def literal(a,b):
    i=ins[a]
    address=a+i.size+i.disp
    raw=read(address,imm(b))
    print(hex(address),raw.hex())
    return raw.decode()

def little(a,size=8):
    return imm(a).to_bytes(size,"little")

empty=little(0x16b3fb8,2).decode()
assert empty=="[]" and imm(0x173f56e)==0x173f7f8
assert [imm(a) for a in (0x16b3feb,0x173f857,0x1702517,0x173eb69,0x16b4324,
        0x170296f,0x173df51)]==[0x173f540,0x17024e0,0x173eb20,0x173d560,0x17019e0,0x173dec0,0x1703770]
detail=bytearray(imm(0x173f7f8))
detail[:8]=little(0x173f81a)
detail[ins[0x173f816].disp:]=little(0x173f80c)
print("data",detail.hex())
assert imm(0x173d587)==imm(0x173d781)==34
esc=base["slot"](0x173d593)
assert all(read(esc+c,1)==b"\0" for c in detail)
code=imm(0x173f852)-2**32
index=code+ins[0x1702550].disp
category=imm(base["table"](0x47e0fc,4)[index])
assert category==5 and imm(base["table"](0x47e30c,8)[category])==code+2**32
message=literal(0x173f83e,0x173f84a)
version,rid,error,c,m,d=[literal(a,b) for a,b in [
    (0x1767cbf,0x1767cc9),(0x1767cee,0x1767cf8),(0x1767d3e,0x1767d48),
    (0x1702830,0x170283c),(0x170285a,0x1702866),(0x170295b,0x1702967)]]
dump=lambda x:json.dumps(x,separators=(",",":"))
cases=[]
for ident in [None,0,7,2**32,"outer",'a"b',r"a\b"]:
    req={version:"2.0",rid:ident,"method":"eth_sendRawTransaction"}
    expected=dump({version:"2.0",rid:ident,error:{c:code,m:message,d:detail.decode()}})
    for suffix in ["",',"params":'+empty,',"params":  '+empty+' ',',"par\\u0061ms":[]']:
        cases.append((dump(req)[:-1]+suffix+'}',expected))
for size in [2,3,7,28]:
    cases.append(tuple('['+','.join(pair[k] for pair in cases[:size])+']' for k in range(2)))
root=Path("src/evm-rpc")
out=Path("work/rpc-missing")
probe=here/"probe.rs"
for f in [root/"Cargo.lock",root/"src/handlers.rs",root/"src/forwarder.rs",
          base["src"]/"lib.rs",probe]:
    print(sha(f.read_bytes()),f.relative_to(Path.cwd()) if f.is_absolute() else f)
print(sp.check_output(["rustc","-V"],text=True).strip())
build = ["cargo","build","--release","--offline","--locked","--message-format=json",
         "--target-dir",out,"--manifest-path",root/"Cargo.toml"]
print(*build)
records = [json.loads(line) for line in sp.check_output(build,text=True).splitlines()]
cmd = ["rustc","--edition=2024","-O",probe.relative_to(Path.cwd())]
for name in ["evm_rpc","global_constants"]:
    lib, = [Path(f) for r in records if r["reason"]=="compiler-artifact"
            and r["target"]["name"]==name for f in r["filenames"] if f.endswith(".rlib")]
    cmd += ["--extern",f"{name}={lib.relative_to(Path.cwd())}"]
cmd += ["-L",f"dependency={out}/release/deps","-o",out/"probe"]
print(*cmd)
sp.check_call(cmd)
payload = "".join(x+"\n" for x,y in cases).encode()
output = sp.check_output([out/"probe"],input=payload)
lines = output.decode().splitlines()
assert len(lines)==len(cases)
diff = [(x,y,z) for (x,y),z in zip(cases,lines) if y!=z]
print(json.dumps(dict(cases=len(cases),mismatches=len(diff),input_sha=sha(payload),
                      output_sha=sha(output),first=diff[:1])))
assert (len(diff)>0 if "--before" in sys.argv else not diff)
if "--before" not in sys.argv:
    mutant=[y.replace(dump(detail.decode()),dump("No more paramS")) for _,y in cases]
    count=sum(a!=b for a,b in zip(mutant,lines))
    assert count==len(cases)
    print("corrupt data detected",count)
