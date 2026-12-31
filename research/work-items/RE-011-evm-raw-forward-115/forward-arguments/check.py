"""Read #115 statically. Only execute the rebuilt offline server probe."""
import json
import runpy
import subprocess as sp
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parents[1]/"RE-016-node115-raw-response-translation/response-result-selection/check.py"))
inspect, imm, ins, read, sha = (base[k] for k in ("inspect","imm","ins","read","sha"))
inspect([0x16b3dd0,0x16ffb20,0x1707920,0x173f540,0x16fd060,0x1702c60,
         0x16ef140,0x1705750,0x1700040,0x16ffcf0,0x17480e0,0x14500d0],
        [(0x16b3f0a,0x16b40ac),(0x16ffb6c,0x16ffb71),(0x1707a70,0x1707ac0),
         (0x1707b1f,0x1707b35),(0x1707ce8,0x1707cf8),(0x173f56b,0x173f58f),
         (0x173f61d,0x173f636),(0x173f83e,0x173f85c),(0x16fd0e5,0x16fd0ea),
         (0x1702da3,0x1702da8),(0x16ef1a6,0x16ef1dd),(0x17057ed,0x17058a7),
         (0x1700067,0x170007f),(0x17000e0,0x170011f),(0x1700150,0x170016c),
         (0x16ffd13,0x16ffdb9),(0x16ffe58,0x16ffe62),(0x16fffb5,0x16fffbe),
         (0x1748782,0x174879c),(0x14500db,0x1450120)])
assert [imm(x) for x in (0x16b3f57,0x16b3feb,0x16ffb6c,0x1707ab4,0x1707cf1,
        0x1707b1f,0x16fd0e5,0x1702da3,0x16ef1a6,0x170582a,0x1700158,0x1700167)] == [
        0x16ffb20,0x173f540,0x1707920,0x1707f23,0x1707d42,0x1702c60,0x1702c60,
        0x16ef140,0x1705750,0x1700040,0x16ffcf0,0x16ffcf0]
key = (imm(0x1707a86).to_bytes(4,"little")+bytes([imm(0x1707a91)])).decode()
assert imm(0x1707a7c)==len(key) and imm(0x1748797)==0x14500d0 and imm(0x1450114)==0x7830
assert key=="bytes" and imm(0x173f852)-2**32==-32602
limit = imm(0x1705895)
assert limit==imm(0x1705881)==256 and ins[0x170589b].mnemonic=="jae"
assert [imm(x) for x in (0x16ffd55,0x16ffe58,0x1705877,0x170587c)]==[1,2,1,2]
cases=[]
def add(params,expected=None):
    request='{"id":5,"method":"eth_sendRawTransaction","params":'+params+'}'
    cases.append((request,"reject" if expected is None else str(expected)))

def both(token,expected=None):
    add("["+token+"]",expected)
    add(json.dumps({"other":[{}],key:None}, sort_keys=True).replace("null",token),expected)

for n in range(-10,2*limit):
    both("[%d]"%n,[n] if 0<=n<limit else None)
for token in ["-0","1.0","1e0","-1","18446744073709551616","true","null",'"1"',"{}","[]"]:
    both("[0,"+token+",1]")
for n in range(limit):
    both('"0x%02X"'%n,[n])
both(json.dumps(list(range(limit)), sort_keys=True),list(range(limit)))
for token in ['""','"0x"','[]']:
    both(token,[])
for token in ['"0X"','"0x1"','"zz"', 'null','{}','true']:
    both(token)
for params in ['[]','{}','{"Bytes":"00"}','{"bytes":[],"bytes":"AA"}','{"bytes":"00","byt\\u0065s":[]}']:
    add(params)
add('{"byt\\u0065s":"fF","other":0}',[255])
add('[[1],2]',[1])
root=Path("src/evm-rpc")
out=Path("work/rpc-arguments")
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
                      output_sha=sha(output),first=diff[:1]), sort_keys=True))
assert (len(diff)>0 if "--before" in sys.argv else not diff)
if "--before" not in sys.argv:
    mutant = ["reject" if y=="[255]" and "[255]" in x else y for x,y in cases]
    errors = [x for (x,_),a,b in zip(cases,lines,mutant) if a!=b]
    assert len(errors)==2
    print("mutant exclusive bound 255 detected",errors)
