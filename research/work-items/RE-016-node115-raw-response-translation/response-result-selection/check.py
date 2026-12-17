"""Run from repository root. Reads the ELF as data and runs only rebuilt Rust."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import sys
import capstone
sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

src = Path("src/node115-raw-response-translation")
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
sha = lambda x: hashlib.sha256(x).hexdigest()
digest = sha(data)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], capstone.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
index = {(r["start"], r["fde"]) for r in header}
ends = {r["start"]:r["end"] for r in records if (r["start"], r["fde"]) in index}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
relocs = sp.check_output(["readelf","-rW",target],text=True).splitlines()

def read(a,n):
    return read_va(data,a,n)

def table(a,n):
    rows = [a+x for x in struct.unpack(f"<{n}i",read(a,n*4))]
    print(hex(a),read(a,n*4).hex(),*[hex(x) for x in rows])
    return rows

def inspect(starts, spans):
    for a in starts:
        raw = read(a,ends[a]-a)
        print(json.dumps(dict(va=hex(a),size=len(raw),target=digest,
                              target_body=sha(raw),comparison="static only")))
        for i in md.disasm(raw,a):
            ins[i.address] = i
            if any(lo<=i.address<hi for lo,hi in spans):
                print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        assert i.address+i.size == ends[a]

def imm(a):
    return ins[a].operands[-1].imm

def slot(a):
    i = ins[a]
    address = a+i.size+i.disp
    line, = [x for x in relocs if x.startswith(f"{address:016x} ")]
    print(line)
    assert line.split()[2] == "R_X86_64_RELATIVE"
    return int(line.split()[-1],16)

def compare(probe, cases):
    build = "work/rpc-selection"
    name = "node115_raw_response_translation"
    for f in sorted([*src.glob("*.rs"),src/"Cargo.lock",src/"Cargo.toml",probe]):
        print(sha(f.read_bytes()),f.relative_to(Path.cwd()) if f.is_absolute() else f)
    for cmd in [["rustc","-V"], ["cargo","build","--locked","--offline","--release",
                "--manifest-path",str(src/"Cargo.toml"),"--target-dir",build],
                ["rustc","--edition=2024","-O",str(probe.relative_to(Path.cwd())),
                 "--extern",f"{name}={build}/release/lib{name}.rlib",
                 "-L",f"dependency={build}/release/deps","-o",build+"/probe"]]:
        print(*cmd)
        print(sp.check_output(cmd,text=True).strip())
    payload = "".join(x+"\n" for x,y in cases).encode()
    output = sp.check_output([build+"/probe"],input=payload)
    got = output.decode().splitlines()
    assert len(got)==len(cases)
    diff = [(x,y,z) for (x,y),z in zip(cases,got) if y!=z]
    print(json.dumps(dict(cases=len(cases),mismatches=len(diff),input_sha=sha(payload),
                          output_sha=sha(output),first=diff[:2])))
    assert not diff

def run():
    inspect([0x1707010,0x1751380,0x1705d50,0x5c4eae0,0x16fdba0,0x16fd8b0,
             0x167a9c0,0x167a940,0x173fe30,0x16fce10,0x17061f0,0x1700a10],
            [(0x17074e4,0x170750e),(0x1751380,0x1751442),(0x1705d90,0x1705e20),
             (0x1705ec0,0x1705f00),(0x5c4eae0,0x5c4eb69),(0x5c4ec31,0x5c4ec81),
             (0x5c4edbf,0x5c4ee70),(0x16fdbc4,0x16fdd36),(0x16fd8f3,0x16fd997),
             (0x167a940,0x167a98f),(0x167a9cb,0x167ab95+6),(0x173fe60,0x173ff31),
             (0x16fce15,0x16fcf0b),(0x1706401,0x1706427),(0x17069d1,0x1706a03),
             (0x1706af4,0x1706b07),(0x1700a8b,0x1700aa1)])
    assert [imm(a) for a in (0x17074ee,0x17513b6,0x175140e,0x1751436,0x16fdcb9,
            0x16fd91d,0x173fe66,0x173fe95,0x167aad7)] == [
            0x1751380,0x1705d50,0x16fdba0,0x16fdf90,0x16fd8b0,0x173fe30,
            0x16fce10,0x16fce10,0x167a940]
    assert slot(0x1705dc0)==slot(0x1705e13)==slot(0x5c4ec31)==0x5c4eae0
    assert slot(0x16fd96c)==0x167a9c0
    assert table(0x9450bc,22)[12:14]==[0x5c4eb2f,0x5c4eb07]
    assert table(0x47dd44,22)[20]==0x16fd8f3
    assert table(0x47dd44,22)[12:14]==[0x16fd947,0x16fd951]
    assert table(0x47db78,8)[3::4]==[0x16fce75,0x16fce7b]
    key=imm(0x16fdc90).to_bytes(4,"little")+imm(0x16fdc9b).to_bytes(2,"little")
    assert key==read(0x47e529,6)==b"result"
    width=imm(0x173fe89)
    assert width==imm(0x16fd963)==32
    assert imm(0x16fce85)==255 and imm(0x16fcea7)==256
    assert imm(0x16fd931)==0x16fdb58 and imm(0x173fea0)==0x173fea9
    assert imm(0x167a987)==0 and imm(0x167ab95)==imm(0x16fd972)==3
    lut=read(0x46d50c,256)
    print("nibbles",lut.hex())
    alphabet=b"0123456789abcdefABCDEF"
    expected_lut=bytes(int(chr(x),16) if x in alphabet else 255 for x in range(256))
    assert lut==expected_lut
    for pos in range(256):
        damaged=bytearray(lut)
        damaged[pos]^=1
        assert damaged!=expected_lut
    print("rejected 256 one-bit corruptions of the target lookup")
    prefix=bytes([imm(0x167a9da),imm(0x167a9df)])
    assert prefix==b"0x"
    cases=[]
    def add(value,answer):
        cases.append(('{"result":'+json.dumps(value)+'}',answer))
    digits=bytes(range(width)).hex()
    for pos in range(64):
        for c in range(128):
            token=digits[:pos]+chr(c)+digits[pos+1:]
            raw=token.encode()
            values=[lut[x] for x in raw]
            expected="fallback" if 255 in values else bytes(
                h*16+l for h,l in zip(values[::2],values[1::2])).hex()
            add(token,expected)
            add(prefix.decode()+token,expected)
    for n in range(70):
        add("a"*n,"a"*64 if n==64 else "fallback")
    add("0X"+digits,"fallback")
    base=list(range(width))
    for n in range(36):
        add(list(range(n)),digits if n==width else "fallback")
    for x in [-1,0,1,255,256,2**64-1,None,False,[],{},0.0,"a"]:
        valid=type(x)==int and 0<=x<=imm(0x16fce85)
        for pos in range(width+1):
            row=base[:pos]+[x]+base[pos+1:]
            if pos==width:
                answer="fallback" if valid else digits
            else:
                answer=bytes(row).hex() if valid else "fallback"
            add(row,answer)
        add(base+[x,None],"fallback")
    for k in ("result","resul\\u0074","Result","results"):
        buf='{"error":null,"'+k+'":"'+digits+'"}'
        ok=k in ("result","resul\\u0074")
        cases.extend([(buf,digits if ok else "fallback"),(buf+"!",f"tail {len(buf)}" if ok else "fallback"),
                      (buf[:-1]+',"result":"'+digits+'"}',"fallback" if ok else digits),
                      (buf[:-1]+',}',"syntax")])
    compare(Path(__file__).with_name("probe.rs"),cases)

if __name__=="__main__":
    run()
