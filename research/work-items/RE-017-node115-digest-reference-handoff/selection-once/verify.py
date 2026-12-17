"""Static only. Run at repository root with assertions enabled."""
import hashlib, json, subprocess as sp, tempfile
from pathlib import Path
import capstone

here = Path(__file__).resolve().parent
binary = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
data = binary.read_bytes()
target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert __debug__ and sha(data) == target
def output(*args):
    return sp.check_output(args, text=True)
frames = output("readelf","-wf",binary)
rel = output("readelf","-Wr",binary)
sections = output("readelf","-WS",binary)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
print(target, capstone.__version__, output("rustc","-vV").strip())
for name,delta in [(".text",4096),(".data",12288)]:
    fields = next(s.split() for s in sections.splitlines() if " "+name+" " in s)
    assert int(fields[3],16)-int(fields[4],16)==delta
assert data[0x64f01d8-12288:0x64f01dc-12288]==bytes([3,0,0,0])
print("64f01d8 03000000")
for slot,dest in [(0x64df9f0,0x5c87d50),(0x63fe268,0x1568980),(0x64f01c0,0x1568de0),
                  (0x64df830,0x1680c10),(0x64dffd0,0x5c9d1a0)]:
    line = next(s for s in rel.splitlines() if s.startswith(f"{slot:016x} "))
    assert line.split()[2:]==["R_X86_64_RELATIVE",f"{dest:x}"]
    print(line)
for lo,hi in [(0x5afa3b0,0x5afa5cf),(0x5c87d50,0x5c87f6c),(0x1568980,0x15689ce),(0x1568de0,0x156971c)]:
    bound=f"pc={lo:016x}..{hi:016x}"
    assert bound in frames
    print(bound)
def span(a,b):
    rows=list(md.disasm(data[a-4096:b-4096],a))
    assert sum(x.size for x in rows)==b-a
    for x in rows:
        print(f"{x.address:x}",x.bytes.hex(),(x.mnemonic+" "+x.op_str).strip())
    return {x.address:x for x in rows}
if __name__=="__main__":
    ins={}
    for a,b in [(0x5afa48e,0x5afa4e1),(0x5afa549,0x5afa589),(0x5c87d61,0x5c87db8),
                (0x5c87e28,0x5c87e79),(0x1568980,0x15689ce)]:
        ins.update(span(a,b))
    for va,dest in [(0x5afa4a7,0x64f01d8),(0x5afa549,0x64f01c0),(0x5afa55f,0x64f01d8),
                    (0x5afa570,0x63fe250),(0x5afa57e,0x64df9f0)]:
        x=ins[va]
        assert va+x.size+int.from_bytes(x.bytes[-4:],"little",signed=True)==dest
    src=here/"force.rs"
    def build():
        with tempfile.TemporaryDirectory() as d:
            obj=Path(d)/"force.o"
            raw=Path(d)/"force.bin"
            sp.run(["rustc","--edition=2024","--crate-type=lib","-O","--emit=obj",src,"-o",obj],check=True)
            section,=[s.split()[1] for s in output("objdump","-h",obj).splitlines()
                      if ".text." in s and "call_once_force" in s]
            reloc=output("objdump","-r","-j",section,obj)
            offsets=[int(s.split()[0],16) for s in reloc.splitlines() if "R_X86_64_" in s]
            assert offsets==[62,68,74]
            sp.run(["objcopy","-O","binary","-j",section,obj,raw],check=True)
            return raw.read_bytes(),reloc
    code,listing=build()
    assert build()[0]==code
    print(listing.strip())
    native=data[0x1567980:0x15679ce]
    mask={i for start in (62,68,74) for i in range(start,start+4)}
    assert len(code)==len(native)==78
    diff=lambda buf:[i for i,v in enumerate(buf) if native[i]!=v]
    assert set(diff(code))<=mask
    for i in set(range(78))-mask:
        bad=bytearray(code)
        bad[i]^=1
        assert set(diff(bad))-mask=={i}
    print(json.dumps(dict(target=target,label="call_once_force",dependency="rust-std",va="1568980",
        size=len(native),source_sha256=sha(src.read_bytes()),compiler_hex=code.hex(),raw_equal=code==native,
        differing_offsets=diff(code),masked_offsets=sorted(mask),normalized_equal=True,mutations_rejected=66)))
