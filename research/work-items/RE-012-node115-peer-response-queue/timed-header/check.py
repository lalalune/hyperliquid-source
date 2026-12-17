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
for path in ["Cargo.lock","connect/registration/deadline/receive.rs","connect/registration/deadline/receive/header.rs"]:
    print(path,sha256((src/path).read_bytes()).hexdigest())
for pair in [(0x2cc1120,0x2cc971b),(0x2b14520,0x2b14696),(0x2b67e50,0x2b69279),
             (0x2b788e0,0x2b79e2e),(0x2b780d0,0x2b782d5)]:
    frame(*pair)
ops=decode([(0x2cc511e,0x2cc5179),(0x2cc51c5,0x2cc51d8),(0x2cc5240,0x2cc52c4),
            (0x2b145e3,0x2b145f6),(0x2b67f1b,0x2b67f28),(0x2b686da,0x2b687ac),
            (0x2b78910,0x2b789ca),(0x2b78adf,0x2b78b7b),(0x2b78bb6,0x2b78be6),
            (0x2b78c34,0x2b78c47),(0x2b78c83,0x2b78cb5),(0x2b78e60,0x2b79049),
            (0x2b791c6,0x2b791ce),(0x2b791f9,0x2b79203)])
pins={
0x2cc512c:"mov byte ptr [r15 + 0x2d1], 1",
0x2cc515d:"lea rsi, [r15 + 0x150]",
0x2b145e3:"lea rdi, [r14 + 0x70]",
0x2cc52bf:"call 0x2b67e50",
0x2b67f1b:"movzx edx, byte ptr [rbx + 0x1f1]",
0x2b67f22:"mov byte ptr [rbx + 0x1eb], dl",
0x2b686e8:"movzx ecx, byte ptr [rbx + 0x1eb]",
0x2b68770:"mov byte ptr [rbx + 0x230], cl",
0x2b68792:"lea r13, [rbx + 0x228]",
0x2b687a7:"call 0x2b788e0",
0x2b78941:"cmp byte ptr [rbx + 8], 0",
0x2b78945:"je 0x2b78c26",
0x2b78c42:"call 0x2b780d0",
0x2b78b05:"call 0x5c842e0",
0x2b78b37:"call 0x5c842e0",
0x2b78b3f:"add r14, r15",
0x2b78b4d:"jne 0x2b78d23",
0x2b78ec4:"call 0x2b780d0",
0x2b78ece:"cmp r12d, 2",
0x2b78ed2:"jne 0x2b78f25",
0x2b78ef4:"je 0x2b78f50",
0x2b78f1e:"mov al, 3",
0x2b78f42:"lock dec qword ptr [rax]",
0x2b78f76:"call 0x2abc7e0",
0x2b78f7f:"jne 0x2b78fc3",
0x2b78fb9:"call 0x2b41590",
0x2b7900f:"call 0x5c84210",
0x2b79043:"jae 0x2b791c6",
0x2b791c6:"cmp bpl, 1",
0x2b791ca:"sete byte ptr [rbx + 0x50]",
0x2b791fe:"jmp 0x2b78e60",
}
controls(ops,pins,[(a,-1) for a in (0x2cc512c,0x2b67f1b,0x2b68770,0x2b78945,0x2b78ec4,0x2b78ece,0x2b78ed2,0x2b78ef4,0x2b78f1e,0x2b78f76,0x2b79043,0x2b791c6,0x2b791fe)])
def imm(a):return ops[a].operands[-1].imm
def rip(a):return a+ops[a].size+ops[a].disp
assert ops[0x2cc512c].disp-ops[0x2cc515d].disp+ops[0x2b145e3].disp==ops[0x2b67f1b].disp
assert ops[0x2b68770].disp-ops[0x2b68792].disp==ops[0x2b78941].disp
assert imm(0x2cc512c)!=imm(0x2b78941)
for table,index,target in [(0x604c44,0,0x2b78924),(0x604c44,4,0x2b78c34),(0x604c44,3,0x2b789a3),(0x604c7c,3,0x2b78c83),(0x604c8c,3,0x2b791f9)]:
    assert table+struct.unpack_from("<i",image,table+4*index)[0]==target
    print(hex(table),index,hex(target))
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,dest in [(0x2b78b1f,"15ed960"),(0x2b78eec,"5ce94c0")]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert row.split()[-1]==dest
    print(row)
delta,=struct.unpack_from("<d",image,rip(0x2b78994))
assert delta==40 and image[rip(0x2b7894f):rip(0x2b7894f)+9]==b"tcp_bytes"
print("tcp_bytes",delta)
expected=bytearray()
counts={"cases":0}
for mode in [0,1,255]:
    limit=imm(0x2b686f2 if mode else 0x2b686f7)
    for seconds in [10,2**63-41,2**63-40]:
        end=seconds+int(delta)
        for stalls in [0,2]:
            for route in range(5):
                for length,marker in [(0,1),(1000,2),(1001,0),(4000000000,255),(4000000001,1)]:
                    expected+=(f"Some(({end}, 999999999))\n" if end<2**63 else "None\n").encode()
                    outcome=str(int(marker==imm(0x2b791c6))) if length<=limit else "L"
                    tail=["DTE"+outcome,"DTER","IDTF","IODTSX","IODTS"][route]
                    expected+=("CC"+"PIO"*stalls+"P"+tail+"\n").encode()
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
