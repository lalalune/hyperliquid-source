"""Run from root on Linux x86-64. Base probe omits the new fixture API."""
from pathlib import Path
import json
import runpy
import subprocess as sp
import sys

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"response-result-selection/check.py"))
inspect, imm, ins, read, sha, table = (base[k] for k in ("inspect","imm","ins","read","sha","table"))
before = sys.argv[1:]==["--before"]
inspect([0x16b3dd0,0x17480e0,0x174c7b0,0x17019e0,0x1767c80,0x173dd20,
         0x173dc60,0x16c1740,0x173e680,0x17027d0,0x173d9b0,0x1705180,0x173ddf0,0x173dec0],
        [(0x16b408f,0x16b40d4),(0x16b40e4,0x16b4150),(0x16b4190,0x16b41fa),
         (0x16b423f,0x16b4329),(0x1748153,0x174815c),(0x174829c,0x174830f),
         (0x174a99a,0x174a9a3),(0x174aafb,0x174ab5c),(0x174b04b,0x174b07f),
         (0x174c7bf,0x174c89d),(0x1701a48,0x1701b68),(0x1767c8d,0x1767d8b),
         (0x173dd8f,0x173dda3),(0x173dcd2,0x173dcf4),(0x16c1761,0x16c180f),
         (0x173e6f2,0x173e706),(0x17027de,0x1702879),(0x170294d,0x17029bc),
         (0x173da21,0x173da36),(0x1705191,0x170526a),(0x173de49,0x173de78),
         (0x173df32,0x173df56)])


def addr(a):
    return a+ins[a].size+ins[a].disp


def literal(a,n):
    value = read(addr(a),n)
    print(hex(addr(a)),value.hex())
    return value.decode()


vt = addr(0x16b408f)+ins[0x16b40a8].disp
rel, = [s for s in base["relocs"] if s.startswith(f"{vt:016x} ")]
print(rel)
assert rel.split()[2]=="R_X86_64_RELATIVE" and int(rel.split()[-1],16)==0x17480e0
assert [imm(a) for a in (0x16b40b3,0x16b4190,0x16b4324,0x1701b63,0x1767d07,
        0x1767d2c,0x173dcef,0x1767d50,0x173e701,0x170294d,0x170296f,0x173df51)]==[
        4,3,0x17019e0,0x1767c80,3,0x173dc60,0x16c1740,0x173e680,0x17027d0,2,0x173dec0,0x1703770]
assert literal(0x16b41af,16)=="\1"+"\0"*15
keys=[literal(a,imm(b)) for a,b in [(0x1767cbf,0x1767cc9),(0x1767cee,0x1767cf8),
      (0x1767d1a,0x1767d24),(0x1767d3e,0x1767d48),(0x1702830,0x170283c),
      (0x170285a,0x1702866),(0x170295b,0x1702967)]]
version,id_key,result,error,code,msg,data = keys
v = literal(0x173dd8f,imm(0x173dd96))
digits = literal(0x16c1783,16)
prefix = imm(0x16c1761).to_bytes(2,"little").decode()
length = imm(0x16c17cf)-1
assert 2*length+len(prefix)==imm(0x16c1802)==66
codes = table(0x47e30c,8)
assert codes[7]==0x170520f and ins[codes[7]].disp==4
signed = lambda n: (n+2**31)%2**32-2**31
fixed = [signed(imm(a)) for a in codes[:7] if a!=codes[4]]
print("fixed codes",fixed)
assert imm(0x17482ed)==imm(0x174ab1a) and imm(0x174aafb)==1 and imm(0x174829c)==0
assert imm(0x174ab15)==imm(0x17482b0)==0x174c7b0
assert literal(0x174c819,27)=="Unable to send transaction."
assert imm(0x174c85c)==30000
dump = lambda x: json.dumps(x,ensure_ascii=False,separators=(",",":"))
cases=[]


def add(body,field,value):
    rid = [None,17,"outer"][len(cases)%3]
    request = dump({"jsonrpc":"2.0","id":rid,"method":"eth_sendRawTransaction","params":["0x01"]})
    cases.append((request+"\n"+body,dump({version:v,id_key:rid,field:value})))


for i in range(256):
    h = bytes((i+7*j)%256 for j in range(length))
    expected = prefix+"".join(digits[b>>4]+digits[b&15] for b in h)
    for wire in [h.hex().upper(),"0x"+h.hex(),list(h)]:
        add(dump({"result":wire,"id":999}),result,expected)
for n in [*fixed,-2**31,2**31-1,0,-32000,-32008]:
    for m in ["peer","λ\n\"\\","\b\f\u001f",""]:
        for val in [None,False,0,[],{"z":1,"a":"☃"},[None,1.25]]:
            expected = {code:n,msg:m}
            if val is not None:
                expected[data] = val
            add(dump({"error":[n,m,val]}),error,expected)
            add(dump({"error":expected}),error,expected)
for body in ["", "null","[]", "{}",'{"error":[0,"x",1]}x']:
    add(body,error,{code:-32000,msg:"Invalid transaction response."})

root=Path("src/evm-rpc")
out=Path("work/rpc-method-envelope")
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
if not before:
    cmd += ["--cfg","replies"]
for name in ["evm_rpc","global_constants"]:
    lib, = [Path(f) for r in records if r["reason"]=="compiler-artifact"
            and r["target"]["name"]==name for f in r["filenames"] if f.endswith(".rlib")]
    cmd += ["--extern",f"{name}={lib.relative_to(Path.cwd())}"]
cmd += ["-L",f"dependency={out}/release/deps","-o",out/"probe"]
print(*cmd)
sp.check_call(cmd)
payload = "".join(x.encode().hex()+"\n" for x,y in cases).encode()
output = sp.check_output([out/"probe"],input=payload)
lines = output.decode().splitlines()
assert len(lines)==len(cases)
diff = [(x,y,z) for (x,y),z in zip(cases,lines) if y!=z]
print(json.dumps(dict(cases=len(cases),mismatches=len(diff),input_sha=sha(payload),
                      output_sha=sha(output),first=diff[:1])))
assert len(diff)==(len(cases) if before else 0)
