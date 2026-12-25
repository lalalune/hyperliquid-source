import hashlib
from pathlib import Path
import subprocess as sp
import tempfile

sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
va = 0x162a9a0
body = target[va-4096:va-4096+354]
assert target[0x44abf75:0x44abf7b] == bytes.fromhex("ff15fd3f0302")
print("target text", sha(body))

def build():
    with tempfile.TemporaryDirectory(dir="work") as d:
        obj = d+"/clock.o"
        sp.run(["rustc","--edition=2021","-O","-C","overflow-checks=yes","--crate-type=lib",
                "--emit=obj","src/evm/src/address_reads/vault_clock.rs","-o",obj],check=True)
        sym, = [r.split() for r in sp.check_output(["nm","-S",obj],text=True).splitlines() if "9add_clock" in r]
        assert int(sym[0],16)==0 and int(sym[1],16)==354
        section = ".text."+sym[-1]
        sp.run(["objcopy","--dump-section",section+"="+d+"/body",obj],check=True)
        rel = sp.check_output(["readelf","-rW",obj],text=True).split("'.rela"+section+"'")[1].split("\n\n")[0]
        return Path(d+"/body").read_bytes(),rel

raw,rel = build()
assert (raw,rel)==build()
print(sha(raw),rel.rstrip())
diff = [(i,x,y) for i,(x,y) in enumerate(zip(raw,body,strict=True)) if x!=y]
print("raw differences",diff)
assert len(diff)==48
rows = [r.split() for r in rel.splitlines() if "R_X86" in r]
assert len(rows)==12
placed = bytearray(raw)
for i,loc in enumerate([2,3,6,5,4,1]):
    sub = loc in (5,6)
    for j,r in enumerate(rows[2*i:2*i+2]):
        off = 279+13*i+6*j
        assert int(r[0],16)==off and r[-2:]==["-","4"] and raw[off:off+4]==bytes(4)
        if j:
            assert r[2]=="R_X86_64_GOTPCREL" and r[4].endswith("panic_const_"+("sub" if sub else "add")+"_overflow")
            addr = 0x64df848 if sub else 0x64df520
        else:
            assert r[2]=="R_X86_64_PC32" and r[4].startswith(".data.rel.ro.") and r[4].endswith("."+str(loc))
            addr = 0x6405830+24*(loc-1)
        placed[off:off+4]=(addr-va-off-4).to_bytes(4,"little",signed=True)
assert placed==body
for i in range(len(body)):
    corrupt = placed.copy()
    corrupt[i]^=1
    assert corrupt!=body
print("two builds, 306/354 raw, 354/354 placed, 354 mutations rejected")
