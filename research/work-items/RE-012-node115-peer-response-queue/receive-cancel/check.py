"""Static #115 observations and independent offline probes."""
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, image, node

src=Path("src/node115-peer-queue")
for path in ["Cargo.lock","connect/registration/deadline.rs","connect/registration/deadline/receive.rs"]:
    print(path,sha256((src/path).read_bytes()).hexdigest())
for pair in [(0x2b67e50,0x2b69279),(0x2b788e0,0x2b79e2e),(0x2ca4090,0x2ca427d),
             (0x2c870b0,0x2c8712c),(0x2c91ef0,0x2c91f7d),(0x2c92940,0x2c929cd)]:
    frame(*pair)
ops=decode([(0x2b686da,0x2b687ca),(0x2b68bb8,0x2b68c0d),(0x2b788f6,0x2b78924),
            (0x2b78efe,0x2b78f25),(0x2b79b0c,0x2b79b32),(0x2b79b68,0x2b79b6b),
            (0x2c870b0,0x2c870c0),(0x2ca4090,0x2ca427d)])
pins={0x2b687a7:"call 0x2b788e0",0x2b687c4:"je 0x2b68bb8",
      0x2b78f1e:"mov al, 3",0x2b79b2e:"mov al, 5",0x2b79b68:"mov byte ptr [rbx + 0x48], al",
      0x2b68bbd:"mov byte ptr [rax], 3",0x2b68bc0:"mov al, 5",0x2b68be9:"je 0x2b68bfd",
      0x2ca40d0:"cmp byte ptr [rbx + 0x401], 3",0x2ca40e7:"je 0x2ca417f",
      0x2ca40fd:"call 0x2c92940",0x2ca4186:"call 0x2c91ef0",0x2ca4195:"je 0x2ca41a6",
      0x2ca41a6:"mov byte ptr [rbx + 0x201], 0",0x2ca41b4:"call 0x2c9d280",
      0x2ca421a:"je 0x2ca422b",0x2ca422b:"mov byte ptr [rbx + 0x201], 0",
      0x2ca425e:"call 0x2c9d280",0x2ca426e:"mov byte ptr [rbx + 0x17c], 0"}
controls(ops,pins,[(a,-1) for a in pins])
def imm(a): return ops[a].operands[-1].imm
def rip(a): return a+ops[a].size+ops[a].disp
base=imm(0x2c870b7)
stage=ops[0x2b68792].disp+ops[0x2b79b68].disp
wrapper=ops[0x2b6872d].disp
operation=ops[0x2b68bc6].disp
assert [stage,wrapper,operation]==[base+ops[a].disp for a in (0x2ca40dd,0x2ca40d0,0x2ca4094)]
assert imm(0x2b78f09)==imm(0x2b79b19)==imm(0x2b687b4)
assert all(ops[a].mnemonic=="inc" for a in (0x2b78f13,0x2b79b23,0x2b687be))
assert base+ops[0x2ca41ad].disp==ops[0x2b686da].disp
assert ops[0x2b686fc].mnemonic=="cmovne"
table=rip(0x2ca40aa)
entry=table+4*(imm(0x2b68bc0)-3)
print("dispatch",hex(table),image[entry:entry+4].hex())
assert table+struct.unpack_from("<i",image,entry)[0]==0x2ca40d0
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,symbol in [(0x2b68be1,"5ce94c0"),(0x2ca41a0,"635de30"),(0x2ca4225,"635de30")]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert symbol in row.split()
    print(row)
expected=bytearray()
counts={"cases":0}
for mode in [0,1]:
    timer=bytes([60 if mode else 5])
    for capacity in [None,0,1,4096]:
        tags=struct.pack("<HBHBHB",stage,imm(0x2b78f1e if capacity is None else 0x2b79b2e),
                         wrapper,imm(0x2b68bbd),operation,imm(0x2b68bc0))
        for route in range(3):
            for fault in range(4):
                expected+=bytes([0,0,0,3,0,mode,91,0])+timer
                if route: expected+=tags
                if route==2: expected+=struct.pack("<Q",imm(0x2b686f2 if mode else 0x2b686f7))+timer
                expected+=b"DT"+(b"B" if capacity else b"")+b"S"+bytes([fault!=0])
                counts["cases"]+=1
def build(mode):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo","rustc","--quiet","--locked","--offline",
                        "--manifest-path",src/"Cargo.toml","--target-dir",tmp]
                       + (["--release"] if mode == "release" else [])+
                       ["--","--emit=obj"],check=True)
        out = Path(tmp)/mode
        probe = Path(tmp)/"probe"
        subprocess.run(["rustc","--edition=2021", "-C", "opt-level="+("3" if mode=="release" else "0"),here/"probe.rs","--extern",
                        f"node115_peer_queue={out}/libnode115_peer_queue.rlib",
                        "-L",f"dependency={out}/deps","-o",probe],check=True)
        data = subprocess.check_output([probe])
        print(len(data),len(expected),data[:70].hex(),expected[:70].hex())
        assert data == expected
        print(mode,sum(counts.values()),sha256(data).hexdigest())
build("debug")
build("release")
