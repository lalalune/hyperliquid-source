"""Static placement of clap 2.34.0 App::get_matches_safe."""
import runpy
from pathlib import Path
import tomllib

if not __debug__:
    raise RuntimeError("assertions required")
q = Path(__file__).resolve().parent
base = runpy.run_path(str(q.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "image sha native rel windows md extents struct json prior lib subprocess".split()})
a = 0x165de90
target = native(a,282)
print(sha(image))
extents({a:a+282,0x165dfb0:0x165e513,0x2ae41e0:0x2ae6d66,0x2b7b640:0x2b7b79c})
assert rel[0x64e1da8]==a
for pc in (0x2ae430b,0x2b7b6b8):
    x = native(pc,6)
    assert x[:2]==b"\xff\x15" and pc+6+struct.unpack("<i",x[2:])[0]==0x64e1da8
    print(hex(pc),x.hex(),"-> 64e1da8 ->",hex(a))
for t in (0x165e570,0x1675a40,0x1680cab,0x635de30):
    w = windows[t]
    src = w["source"]
    z = src["offset"]
    n = w["end"]-t
    x = Path(src["path"]).read_bytes()[z:z+n]
    assert x==native(t,n) and sha(x)==src["body_sha256"]
    print(hex(t),w["label"],n,sha(x))
for slot,t in [(0x64e1290,0x5c9a530),(0x64df4a0,0x635de30),(0x64df4c0,0x1680cab)]:
    assert rel[slot]==t
    print(hex(slot),hex(t))
stub = native(0x63f0a50,6)
assert stub[:2]==b"\xff\x25" and 0x63f0a56+struct.unpack("<i",stub[2:])[0]==0x64ee178
rows = subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True).splitlines()
for slot,name in [(0x64df508,"memcpy@"),(0x64ee178,"_Unwind_Resume@")]:
    row, = [r for r in rows if r.startswith(f"{slot:016x} ") and name in r]
    print(row)


def build(i):
    d = Path(f"work/audit-entry-{i}")
    clap, = [p for p in tomllib.loads((d/"Cargo.lock").read_text())["package"] if p["name"]=="clap"]
    assert clap["version"]=="2.34.0"
    print(i,clap["checksum"],sha((d/"src/main.rs").read_bytes()),sha((d/"Cargo.lock").read_bytes()))
    found = []
    for path in sorted((d/"target/release/deps").glob("w5_cli*clap-*.rcgu.o")):
        o = prior["NAME"]["Object"](path.read_bytes())
        for s in o.syms:
            if s[4] and "App16get_matches_safe17" in s[0]:
                fields = lib["relocations"](o,s)
                consumer, = [z for z in o.syms if z[0]==fields[2][3] and z[4]]
                print("borrowed consumer",consumer[4],sha(o.symbol_bytes(consumer)),"target",1379)
                found.append((s[0],o.symbol_bytes(s),fields,clap["checksum"]))
    one, = found
    return one


one = build(1)
assert one==build(2)
label,b,fields,crate = one
assert len(b)==len(target)
roles = {"memcpy":0x64df508,"args_os":0x64e1290,"get_matches_from_safe_borrow":a+0x120,
         "clap..app..App":0x165e570,"_rjem_sdallocx":0x64df4a0,"IntoIter":0x1675a40,
         "panic_in_cleanup":0x64df4c0,"_Unwind_Resume":0x63f0a50}
bindings = []
for p,k,add,name in fields:
    t, = [v for key,v in roles.items() if key in name]
    assert k==(9 if t>=0x64df000 else 4) and add==-4
    bindings.append(t)
assert len(bindings)==12
place = lambda ts: lib["apply"](a,b,fields,ts)
assert place(bindings)==target
for i,t in enumerate(bindings):
    assert place(bindings[:i]+[t+1]+bindings[i+1:])!=target
assert target!=native(a+1,len(b)) and target!=b[:-1]
print("compiler",b.hex())
print("placed",target.hex())
for ins in md.disasm(target,a):
    print(hex(ins.address),ins.bytes.hex(),(ins.mnemonic+" "+ins.op_str).rstrip())
assert ins.address+ins.size==a+282
print(json.dumps(dict(target_sha256=sha(image),start=hex(a),size=len(b),offset=0,label=label,
    dependency="clap 2.34.0",crate_sha256=crate,source_sha256=sha(b),placed_sha256=sha(target),
    raw_equal=sum(x==y for x,y in zip(b,target)),placed_equal=len(b),masks=[],
    relocations=[[*f,hex(t)] for f,t in zip(fields,bindings)],rejected_rebindings=len(fields)), sort_keys=True))
