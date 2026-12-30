"""RE-012 #3921 static call chain and synthetic snapshot oracle."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from subprocess import check_output as run
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
src = Path("src/node115-position-integer")
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115", digest)
for tool in ("rustc","python3","objdump","readelf"):
    print(run([tool,"--version"]).decode().splitlines()[0])
from struct import pack, unpack_from
from collections import Counter
import capstone as cs
print("capstone", cs.__version__)
elf=node.read_bytes()
frames=run(["readelf","-wf",node]).decode().splitlines()
print(next(l for l in frames if "pc=0000000002c7fd80..0000000002c80666" in l))
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
a,b=0x2c7fd80,0x2c80666
ins={i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
saved=(here.parent/"owner.capstone.tsv").read_text(encoding="utf-8").splitlines()
assert len(saved)==len(ins)==486
stores=[]
for i,line in zip(ins.values(),saved,strict=True):
    assert line.split()[:2]==[f"{i.address:x}",i.bytes.hex()]
    dest=i.operands[0] if i.operands else None
    store=dest and dest.type==cs.x86.X86_OP_MEM and dest.mem.base==cs.x86.X86_REG_RBX
    if store:
        stores.append((dest.mem.disp,dest.size))
    if store or i.address<0x2c7fda8 or any(l<=i.address<h for l,h in [
        (0x2c7fdef,0x2c7fe36),(0x2c7fed1,0x2c7ff33),(0x2c80113,0x2c8013b),
        (0x2c801be,0x2c801d9),(0x2c801f6,0x2c8020b)]):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
assert stores==[(0,8),(32,8),(40,8),(48,8),(0,8),(8,8),(16,8),(24,8),(56,4),(60,4),
                (64,8),(72,16),(88,8),(96,8),(104,16),(120,16),(136,1)]
print("FDE source instruction bytes checked",len(ins),"stores",stores)
def disp(pc):
    return ins[pc].operands[-1].mem.disp
scales=unpack_from("<256d",elf,0x5f1880)
price=unpack_from("<7d",elf,0x5ed748)
unit=unpack_from("<d",elf,0x4599a0)[0]
def bits(v):
    return int.from_bytes(pack("<d",v),"little")
s=2**63
def sat(v):
    return min(s-1,max(-s,v))
def oracle(buf,key,m,k,g,length):
    def load(pc,fmt):
        return unpack_from("<"+fmt,buf,disp(pc))
    q,=load(0x2c7fd94,"q")
    if q==0:
        return "empty"
    group=(key*ins[0x2c7fe22].operands[1].imm)>>75
    idx=key-10000*group
    if idx>=2:
        return "Selection(MarkBounds)"
    if idx==0:
        m=k=0
    valid=group==g and idx<length
    p=q*m
    if m>=s or not -s<=p<s:
        return "Numeric(Prefix(MarkOrProductBoundary))"
    e,=load(0x2c7fe1e,"Q")
    if e>=s:
        return "Numeric(Prefix(EntrySignBoundary))"
    ep="None"
    if e>=abs(q):
        if not valid:
            return "Asset(EntryAsset)"
        if k>6:
            return "Asset(EntryDecimals)"
        ep=f"Some({bits(float(e//abs(q))/price[6-k])})"
    d,=load(0x2c7fdf3,"I")
    if not d:
        return "Numeric(ZeroDivisor)"
    tier,=load(0x2c801f6,"I")
    if tier>=50:
        return "Tier(MissingMetadata)"
    if not valid:
        return "Asset(FinalAsset)"
    tag,=load(0x2c7fdef,"I")
    adj,=load(0x2c7fdfc,"q")
    x,=load(0x2c7fe05,"q")
    y,z=load(0x2c7fe11,"qq")
    pnl=p-(e if q>0 else -e) if e else 0
    margin=max(0,sat(p+adj)) if tag==1 else abs(p)//d
    lanes=[float(adj)/unit,float(q)/scales[k],float(abs(p))/unit,float(pnl)/unit,
           float(sat(pnl*d))/float(e) if e else 0.,float(margin)/unit,
           float(x)/unit,float(y)/unit,float(z)/unit]
    name="[81, 0, 82]" if idx else "[]"
    end=79 if tier==49 and abs(p)>=6 else 50
    return "["+", ".join([ep]+[f"Some({v})" for v in [tag,d,*map(bits,lanes)]])+f"] {name} {k} {end}"
inputs=[]
expected=[]
for q,e,m,k,tier,(t,d,adj),(key,g,length) in product(
        [0,1,-3,-s,2**32+1],[0,1,3,s-1,s],[0,2,s-1,s],[0,6,7,255],[0,49,50],
        [(0,3,7),(1,2**32-1,-s),(2,0,0)],
        [(10001,1,2),(10001,0,2),(10001,1,1),(10000,1,1),(10002,1,2)]):
    buf=pack("<IIqqqqqQI",t,d,adj,q,2**53+3,-19,s-1,e,tier)
    inputs.append(f"{buf.hex()} {key} {m} {k} {g} {length}\n")
    expected.append(oracle(buf,key,m,k,g,length))
data="".join(inputs).encode()
print(len(inputs),sha256(data).hexdigest(),sha256(str(expected).encode()).hexdigest())
print(Counter("normal" if x.startswith("[") else x for x in expected))
print(next(x for x in expected if x.endswith(" 79")))
deps = {"selection":src/"selection.rs", "tier_search":src/"tier_search.rs",
        "node115_margin_range":Path("src/node115-margin-range/src/lib.rs"),
        "node115_margin_tree_range":Path("src/node115-margin-tree-range/lib.rs"),
        "tier":src/"tier.rs", "tier_binding":src/"tier_binding.rs", "asset":src/"asset.rs",
        "node115_position_integer":src/"lib.rs","margin":src/"margin.rs",
        "ratio":src/"ratio.rs","numeric":src/"numeric.rs"}
unit = src/"direct.rs"
for f in [*deps.values(),unit,here/"driver.rs"]:
    print(f.name if f.is_absolute() else f,sha256(f.read_bytes()).hexdigest())
with TemporaryDirectory() as tmp:
    out=Path(tmp)
    for opt in ("0","3"):
        args=["rustc","--edition=2021","-Copt-level="+opt,"-L",tmp]
        for name,f in deps.items():
            lib=out/f"lib{name}.rlib"
            run(args+["--crate-type=rlib","--crate-name",name,f,"-o",lib])
            args+=["--extern",f"{name}={lib}"]
        for old,new in [("",""),("signed(16)","signed(24)"),("signed(48)","signed(40)"),
                        ("signed(32)","signed(24)"),("signed(8)","signed(40)"),
                        ("[..4]","[4..8]"),("divisor == 0","divisor == 3"),
                        ("assets.entry_decimals(&p).map_err(Stop::Asset)?;",""),
                        ("range,","range: range.min(50),")]:
            if opt=="0" and old:
                continue
            code=unit.read_text(encoding="utf-8")
            assert not old or code.count(old)==1,old
            (out/"direct.rs").write_text(code.replace(old,new), encoding="utf-8")
            lib=out/"libdirect.rlib"
            run(args+["--crate-type=rlib",out/"direct.rs","-o",lib])
            run(args+["--extern",f"direct={lib}",here/"driver.rs","-o",out/"driver"])
            actual=run([out/"driver"],input=data).decode().splitlines()
            diff=sum(x!=y for x,y in zip(actual,expected,strict=True))
            print(opt,repr(old),repr(new),"mismatches",diff)
            assert bool(diff)==bool(old)
