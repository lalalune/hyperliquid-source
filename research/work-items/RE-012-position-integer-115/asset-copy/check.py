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
frames = run(["readelf","-wf",node]).decode().splitlines()
print(next(l for l in frames if "pc=0000000002c7fd80..0000000002c80666" in l))
rel = run(["readelf","-rW",node]).decode().splitlines()
for slot,target in [("480","6355830"),("508","memcpy@GLIBC_2.14"),("498","141e264"),("830","1680c10")]:
    print(next(l for l in rel if l.startswith("00000000064df"+slot+" ") and target in l))
import capstone as cs
print(cs.__version__)
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail=True
elf=node.read_bytes()
start=0x2c7fd80
ins={i.address:i for i in md.disasm(elf[start-4096:0x2c80666-4096],start)}
assert len(ins)==486
for a,b in [(0x2c7ffc4,0x2c7ffd8),(0x2c8007e,0x2c800b1),(0x2c802d5,0x2c8036c),
            (0x2c803d9,0x2c803e5),(0x2c804ce,0x2c804dd),(0x2c804ea,0x2c80500),
            (0x2c8055d,0x2c8056a),(0x2c8060d,0x2c80628)]:
    for pc,i in ins.items():
        if a<=pc<b:
            print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
def op(pc):
    return ins[pc].operands[-1]
for pc,j,dst in [(0x2c80087,'jne',0x2c8055d),(0x2c80091,'jae',0x2c8055d),
                 (0x2c800ab,'jae',0x2c8061b),(0x2c802de,'jne',0x2c804ea),
                 (0x2c802ee,'jae',0x2c80351),(0x2c80303,'je',0x2c804ce),
                 (0x2c80358,'jae',0x2c804f3),(0x2c804d5,'jb',0x2c8035e)]:
    assert ins[pc].mnemonic==j and op(pc).imm==dst
for pc,slot in [(0x2c80318,0x64df480),(0x2c80335,0x64df508),(0x2c80615,0x64df498)]:
    assert ins[pc].mnemonic=='call' and pc+ins[pc].size+op(pc).mem.disp==slot
expected=[]
for n,dec in product([0,1,3,4,5,2**64-1],range(256)):
    rows=bytearray([165]*96)
    for i in range(3):
        rows[32*i+8:32*i+24]=(91+i).to_bytes(8,'little')+n.to_bytes(8,'little')
        rows[32*i+29]=(dec+i)%256
    regions={91:[0,255,1,2],93:[3,0,4,5]}
    for group,index in product([9,10,9+2**32],[0,1,2,3,2**64-1]):
        if group!=9 or index>=3:
            expected.append("-1 bounds")
            continue
        early=rows[(index<<op(0x2c8009e).imm)+op(0x2c800a2).mem.disp]
        if early>=op(0x2c800a7).imm:
            early=-2
        def word(pc):
            k=(index<<op(0x2c802f7).imm)+op(pc).mem.disp
            return int.from_bytes(rows[k:k+8],'little')
        length=word(0x2c802fb)
        buf=regions.get(word(0x2c8030b),[])
        exponent=rows[(index<<op(0x2c80362).imm)+op(0x2c80366).mem.disp]
        late="memory" if length>len(buf) else f"{exponent} {buf[:length]}"
        expected.append(f"{early} {late}")
print(len(expected),sha256(str(expected).encode()).hexdigest())
unit=src/"asset.rs"
for f in [src/"selection.rs",unit,here/"driver.rs"]:
    print(f.name,sha256(f.read_bytes()).hexdigest())
with TemporaryDirectory() as tmp:
    out=Path(tmp)
    for opt in ("0","3"):
        args=["rustc","--edition=2021","-Copt-level="+opt,"-L",tmp]
        run(args+["--crate-type=rlib",src/"selection.rs","-o",out/"libselection.rlib"])
        args+=["--extern",f"selection={out}/libselection.rlib"]
        for old,new in [("",""),("self.group != p.group","self.group as u32 != p.group as u32"),
                        ("p.index","p.index.saturating_sub(1)"),(">= 7","> 7"),
                        ("row[29]","row[28]"),("8..16","0..8"),("16..24","8..16"),("len != 0","len != 1")]:
            if opt=="0" and old:
                continue
            code=unit.read_text(encoding="utf-8")
            assert not old or code.count(old)==1
            (out/"asset.rs").write_text(code.replace(old,new), encoding="utf-8")
            run(args+["--crate-type=rlib",out/"asset.rs","-o",out/"libasset.rlib"])
            run(args+["--extern",f"asset={out}/libasset.rlib",here/"driver.rs","-o",out/"driver"])
            actual=run([out/"driver"]).decode().splitlines()
            diff=sum(x!=y for x,y in zip(actual,expected,strict=True))
            print(opt,repr(old),repr(new),"mismatches",diff)
            assert bool(diff)==bool(old)
