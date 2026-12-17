"""Rebuild independent Rust, link offline and compare all bytes of three symbols."""
import sys,json
from pathlib import Path
folder=Path(__file__).resolve().parent
sys.dont_write_bytecode=True
sys.path.insert(0,str(folder.parent/"raw-syntax"))
from replay import decode,show,b,src,target,check_output,sha,TemporaryDirectory
from link import link
source=src/"raw_type.rs"
for f in [source,src/"raw_custom.rs",src/"raw_unexpected.rs",folder.parent/"raw-unexpected/Cargo.toml"]:
    print(f,sha(f.read_bytes()))
for tool in ("cargo","ld","objcopy"):
    print(check_output([tool,"--version"],text=True).splitlines()[0])
ranges=[(0x5c54bd0,0x5c54c2e),(0x5c57950,0x5c57960),(0x5c54e00,0x5c54e86)]
ins={}
for a,z in ranges+[(0x17006b0,0x17009b7),(0x173ed60,0x173edb5),(0x1740000,0x1740019)]:
    for va,i in decode(a,z).items():
        ins[va]=i
        if a!=0x17006b0 or va in (0x17007c0,0x17008ca): show(i)
def rip(a):return a+ins[a].size+ins[a].disp
rel=check_output(["readelf","-rW",target],text=True).splitlines()
def resolve(slot,dest):
    row,=(r for r in rel if r.startswith(f"{slot:016x} "))
    print(row)
    assert "RELATIVE" in row and int(row.split()[-1],16)==dest
resolve(rip(0x17007c0),0x5c56b60)
assert rip(0x17008ca)==0x64e0900
resolve(0x64e0900,0x5c54bd0)
assert rip(0x5c54bf8)==0x64ec4f0
resolve(0x64ec4f0,0x5c55110)
assert rip(0x5c54c0c)==0x5c57950 and ins[0x5c57957].disp==24
resolve(0x640bc90+24,0x1740000)
assert ins[0x5c54c24].operands[0].imm==0x5c54e00
resolve(rip(0x5c54e68),0x5c53f00)
assert ins[0x173ed67].disp==24 and ins[0x173ed74].operands[0].imm==0x17009c0
va=rip(0x5c54c18)
fmt=b[va:va+30]
print(hex(va),fmt)
assert va==0x44f07a and fmt==b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
def build(tmp,release):
    check_output(["cargo","build","--offline","--locked","-q","--manifest-path",
                  folder/"Cargo.toml","--target-dir",tmp]+(["--release"] if release else []))
    path=tmp/("release" if release else "debug")
    result=check_output([path/"typed"])
    print(result.decode())
    assert result.endswith(b"syntax 96 data 77394\n")
    assert b'"-0" invalid type: floating point `-0.0`, expected raw value at line 1 column 36\n' in result
    if not release:return result
    bodies,pattern=link(path/"libtyped3922.rlib",tmp)
    assert pattern[:30]==fmt and pattern[:29]+b'!'!=fmt
    rows=[]
    for (label,code),(a,z) in zip(bodies,ranges):
        ref=b[a-4096:z-4096]
        assert (code==ref)==(a!=0x5c54e00)
        assert bytes([code[0]^1])+code[1:]!=ref
        rows.append(dict(label=label,address=hex(a),size=len(ref),target=sha(b),
            source_sha256=sha(source.read_bytes()),dependency="shared serialization reconstruction",
            compiler_hex=code.hex(),compiler_size=len(code),offset=0,raw_equal=code==ref,
            target_body_sha256=sha(ref),masks=[]))
    return result,rows
with TemporaryDirectory(dir="work") as tmp:
    output=build(Path(tmp),False)
runs=[]
for _ in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        result,rows=build(Path(tmp),True)
        assert result==output
        runs.append(rows)
assert runs[0]==runs[1]
for row in runs[0]:print(json.dumps(row))
