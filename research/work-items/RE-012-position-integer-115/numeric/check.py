"""RE-012 static oracle. Executes only independent Rust."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output as run
from tempfile import TemporaryDirectory
from itertools import product

here = Path(__file__).resolve().parent
src = Path("src/node115-position-integer")
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115",digest)
for tool in ("rustc","python3","objdump","readelf"):
    print(run([tool,"--version"]).decode().splitlines()[0])
from struct import pack, unpack_from
from collections import Counter

elf=node.read_bytes()
for l in run(["readelf","-lW",node]).decode().splitlines():
    if l.strip().startswith("LOAD"):
        print(l.rstrip())
for l in run(["readelf","-wf",node]).decode().splitlines():
    if "pc=0000000002c7fd80" in l:
        print(l)
for a,b in [(0x2c7fd91,0x2c7fda8),(0x2c7fdef,0x2c7fe63),(0x2c7ff01,0x2c7ffd8),
            (0x2c80078,0x2c800df),(0x2c80354,0x2c804b9),(0x2c8061b,0x2c80628)]:
    asm=run(["objdump","-dw","-Mintel",f"--start-address={a}",f"--stop-address={b}",node]).decode()
    print("\n".join(l.split(" <")[0].rstrip() for l in asm.splitlines() if ":\t" in l))

def read(a,fmt):
    import struct
    print(hex(a),elf[a:a+struct.calcsize(fmt)].hex())
    return unpack_from("<"+fmt,elf,a)

price=read(0x5ed748,"7d")
sizes=read(0x5f1880,"256d")
assert sizes[0]==1 and all(b==a*10 for a,b in zip(sizes,sizes[1:]))
assert sizes[:7]==price
print("sequential scales",len(sizes),"single rounding differences",sum(v!=float(10**i) for i,v in enumerate(sizes)))
_,mag_scale=read(0x451ce0,"2d")
unit,=read(0x4599a0,"d")
low,high=read(0x450e80,"2d")
magic=read(0x451210,"2I")
bias=read(0x450170,"2d")
def unsigned(n):
    parts=unpack_from("<dd",pack("<IIII",n%2**32,magic[0],n>>32,magic[1]))
    return (parts[1]-bias[1])+(parts[0]-bias[0])

s=2**63
def sat(n):
    return min(s-1,max(-s,n))
def bits(x):
    return unpack_from("<Q",pack("<d",x))[0]
def oracle(q,m,e,t,d,a,x,y,z,k):
    p=q*m
    if m>=s or not -s<=p<s:
        return "Prefix(MarkOrProductBoundary)"
    if e>=s:
        return "Prefix(EntrySignBoundary)"
    pnl=(p-e if q>0 else p+e) if e else 0
    value=None
    if e>=abs(q):
        if k>=7:
            return "EntryDecimals"
        value=bits(float(e//abs(q))/price[6-k])
    if not d:
        return "ZeroDivisor"
    selected=max(0,sat(p+a)) if t==1 else abs(p)//d
    lanes=[float(a)/unit,float(q)/sizes[k],unsigned(abs(p))/mag_scale,float(pnl)/unit,
           float(sat(pnl*d))/float(e) if e else 0.,unsigned(selected)/low,
           float(x)/high,float(y)/low,float(z)/high]
    return "["+", ".join("None" if n is None else f"Some({n})" for n in [value,t,d,*map(bits,lanes)])+"]"

cases=[]
for q,m,e,k in product([-s,-3,-1,1,3,2**32+1,s-1],[0,1,3,2**53+1,s-1,s],
                        [0,1,2,3,5,2**32,2**53+3,s-1,s],[0,1,3,5,6,7,25,255]):
    for t,d,a in [(0,1,-s),(1,3,s-1),(1,2**32-1,-s),(2,0,1)]:
        cases.append((q,m,e,t,d,a,-s+1,2**53+3,-17,k))
cases.extend((-1,1,0,0,1,3,-5,7,-9,k) for k in range(256))
data="".join(" ".join(map(str,c))+"\n" for c in cases).encode()
expected=[oracle(*c) for c in cases]
print(len(cases),sha256(data).hexdigest(),Counter("stored" if x.startswith("[") else x for x in expected))
for i in (0,1,300,-231,-1):
    print(cases[i],expected[i])
deps={"selection":src/"selection.rs","node115_position_integer":src/"lib.rs",
      "margin":src/"margin.rs","ratio":src/"ratio.rs"}
unit=src/"numeric.rs"
for f in [*deps.values(),unit,here/"driver.rs"]:
    print(f.name,sha256(f.read_bytes()).hexdigest())
with TemporaryDirectory() as tmp:
    out=Path(tmp)
    for opt in ("0","3"):
        args=["rustc","--edition=2021","-Copt-level="+opt,"-L",tmp]
        for name,f in deps.items():
            run(args+["--crate-type=rlib","--crate-name",name,f,"-o",out/f"lib{name}.rlib"])
            args+=["--extern",f"{name}={out}/lib{name}.rlib"]
        for old,new in [("",""),("6u8","5u8"),("d.quotient","d.remainder"),("tail[1]","tail[2]"),
                        ("margin.magnitude as f64","margin.magnitude as i64 as f64"),
                        ("SCALES[decimals as usize]","units"),("pnl as f64","pnl.unsigned_abs() as f64")]:
            if opt=="0" and old:
                continue
            code=unit.read_text(encoding="utf-8")
            assert not old or code.count(old)==1
            (out/"numeric.rs").write_text(code.replace(old,new), encoding="utf-8")
            run(args+["--crate-type=rlib",out/"numeric.rs","-o",out/"libnumeric.rlib"])
            if not old:
                obj=out/"numeric.o"
                run(args+["--crate-type=rlib","--emit=obj",unit,"-o",obj])
                table=elf[0x5f1880:0x5f2080]
                blob=obj.read_bytes()
                offset=blob.index(table)
                print("object table",opt,hex(offset),len(table),sha256(table).hexdigest())
                for line in run(["readelf","-SW",obj]).decode().splitlines():
                    if "PROGBITS" in line and "000800" in line:
                        print("rodata offset and size",*line.split("PROGBITS")[1].split()[1:3])
                assert blob[offset:offset+56]==elf[0x5ed748:0x5ed780]
                damaged=bytearray(table)
                damaged[200]^=1
                assert bytes(damaged) not in blob
                print("mutated scale[25] rejected")
            run(args+["--extern",f"numeric={out}/libnumeric.rlib",here/"driver.rs","-o",out/"driver"])
            actual=run([out/"driver"],input=data).decode().splitlines()
            diff=sum(x!=y for x,y in zip(actual,expected,strict=True))
            print(opt,repr(old),repr(new),"mismatches",diff)
            assert bool(diff)==bool(old)
