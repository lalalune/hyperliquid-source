"""Static #115 selector and projection comparison. No captured execution."""
import collections
import pathlib
import struct
import subprocess
import sys
import tempfile

here = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "position-scan-base"))
from replay import inspect_target, run, sha, src, target

base = 0x64fb8f0
pack = struct.pack_into

def inspect():
    inspect_target([
        (0x2f063f0,0x2f06439,"772501b437c5a3dcb06cf4c63fe43f510590589b859286e9f44c7b8e636b731a",0x2f0642b),
        (0x3c43150,0x3c432f4,"a4854157cc006779c4207eacafc063d1b2364e74928449ec793974f7ba3abc1f",0x3c4315f),
        (0x4556c50,0x4556d6b,"9df5403fa946c9fa02eb09214f1b45f887d1ed73e722e596e00f33e8539a41c2",0x4556c79),
    ])
    frames = run("readelf","-wf",target).splitlines()
    for pair in ("3c43150..0000000003c432f4","4556c50..0000000004556d6b"):
        line, = [l for l in frames if "pc=000000000"+pair in l]
        print(line)
    reloc = run("readelf","-rW",target).splitlines()
    for addr,dest in ((0x64e6dc0,"3c43150"),(base,"38dfb50")):
        line, = [l for l in reloc if l.startswith(f"{addr:016x} ")]
        assert line.split()[-2:] == ["R_X86_64_RELATIVE",dest]
        print(line)
    section, = [l for l in run("readelf","-SW",target).splitlines() if " .data " in l]
    print(section)
    assert "00000000064efa20 64eca20" in section
    guard = target.read_bytes()[0x64fa8f0:0x64fa8f4]
    assert guard == b"\x03\0\0\0"
    print("guard VA 0x64fd8f0 initial",guard.hex())

def expected(words, scale):
    # Fixed +1 quantity, 2M product, -100k helper, zero R8, zero exponent.
    margin = 2000000 // (scale * 2)
    price = ((margin-2100000)/1000000) / (1/(scale*2)-1)
    return " ".join(map(str,(*words,margin,struct.unpack("<Q",struct.pack("<d",price))[0])))

def compare(cases):
    position = pathlib.Path("src/info-api/src/position.rs")
    for f in [position,*sorted(position.with_suffix("").glob("*.rs")),*sorted(src.glob("*.rs"))]:
        print(f,sha(f.read_bytes()))
    stdin = "".join(f"{k} {g} {d.hex()}\n" for k,g,d,e in cases)
    want = [e for k,g,d,e in cases]
    print("inputs",sha(stdin.encode()),collections.Counter(e if not e[0].isdigit() else "hit" for e in want))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = pathlib.Path(tmp)
        for f in [position,position.with_suffix("")]:
            (root/f.name).symlink_to(f.resolve())
        (root/"main.rs").write_bytes((here/"check.rs").read_bytes())
        for opt in ["0","3"]:
            flags = ["rustc","--edition=2021","-C","opt-level="+opt]
            lib = root/"libnode115_risk_candidate_scan.rlib"
            exe = root/"check"
            subprocess.run(flags+["--crate-name=node115_risk_candidate_scan","--crate-type=rlib",src/"lib.rs","-o",lib],check=True)
            subprocess.run(flags+[root/"main.rs","-Adead_code","-Aunused_imports","--extern",f"node115_risk_candidate_scan={lib}","-o",exe],check=True)
            got = subprocess.check_output([exe],input=stdin,text=True).splitlines()
            assert len(got)==len(want)
            for i,(a,b) in enumerate(zip(got,want)):
                assert a==b,(i,a,b)
            print("opt",opt,"matched",len(got),"of",len(want),sha("\n".join(got).encode()))

def ring():
    for key in range(50):
        data = bytearray(1800)
        # Context is a separate borrow. Only +88 matters for small keys.
        pack("<Q",data,88,123)
        pack("<4Q",data,key*32,1,base+1700,0,1)
        data[1732] = key+1
        yield key,0,data,expected((1,0,base+key*32,struct.unpack_from("<Q",data,88)[0]),key+1)
        yield key,3,data,"Initialization"
    for cap in range(1,10):
        for head in range(cap):
            for count in range(cap+1):
                keys = [50,75,150,300,301,2**31-1,2**31,2**32-2,2**32-1][:count]
                data = bytearray([165])*(96+cap*112)
                pack("<4Q",data,48,cap,base+96,head,count)
                hits = {}
                for j,k in enumerate(keys):
                    slot = 96+72*((head+j)%cap)
                    row = 96+72*cap+40*j
                    pack("<I",data,slot,k)
                    pack("<6Q",data,slot+16,k+8,j,1,base+row,0,1)
                    pack("<Q",data,slot+64,k+77)
                    pack("<4QB",data,row,0,0,0,0,j+1)
                    hits[k] = expected((k+8,j,base+slot+32,k+77),j+1)
                for key in sorted(set(keys+[50,51,100,299,2**31,2**32-1])):
                    yield key,3,data,hits.get(key,"Diagnostic")
    for cap,head,count in [(0,0,1),(2,2,1),(1,0,2),(2,0,1)]:
        data = bytearray(96)
        pack("<4Q",data,48,cap,base+96,head,count)
        yield 50,0,data,"Snapshot"

if __name__ == "__main__":
    inspect()
    compare(list(ring()))
