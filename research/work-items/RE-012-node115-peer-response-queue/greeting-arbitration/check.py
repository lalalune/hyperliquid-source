"""Static #115 observations, compiler sections and independent offline probes."""
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, image, node, span

src=Path("src/node115-peer-queue")
for name in ["Cargo.lock","connect/registration.rs","connect/registration/deadline.rs",
             "connect/registration/completion/greeting.rs","../node115-owned-frame-send/lib.rs"]:
    print(name,sha256((src/name).read_bytes()).hexdigest())
for b in [(0x2b67e50,0x2b69279),(0x2b7a290,0x2b7b523),(0x2b788e0,0x2b79e2e),
          (0x2cc1120,0x2cc971b),(0x2c870b0,0x2c8712c),(0x2ca4090,0x2ca427d),
          (0x5ce94c0,0x5ce95b7),(0x5cf2d30,0x5cf2fef)]:
    frame(*b)
ops=decode([(0x2b7afb1,0x2b7b0f2),(0x2b7b12e,0x2b7b134),
            (0x2b7b17d,0x2b7b18d),(0x2b7b1e1,0x2b7b22d),
            (0x2b7b326,0x2b7b383),(0x2b7a6c6,0x2b7a702),
            (0x2b67ec3,0x2b67edf),(0x2b67f7f,0x2b67fa4),
            (0x2b684ab,0x2b6851e),(0x2b68686,0x2b687ac),
            (0x2b68b13,0x2b68b3e),(0x2b68bc6,0x2b68c1f),
            (0x5ce9516,0x5ce9544),(0x5ce9583,0x5ce959b),
            (0x5cf2e90,0x5cf2eae),(0x5cf2ee7,0x5cf2f15),
            (0x2cc52a8,0x2cc5321),(0x2cc536d,0x2cc537c),
            (0x2c870b0,0x2c870c0),(0x2ca4090,0x2ca40ba),
            (0x2ca414d,0x2ca417f),(0x2ca41ad,0x2ca41c0),
            (0x2b78910,0x2b78941),(0x2b79038,0x2b79049),
            (0x2b79abd,0x2b79ad4)])
pins={
 0x2b7afda:"call 0x5cdfc90",0x2b7afc3:"je 0x2b7b04c",
 0x2b7b025:"jne 0x2b7afc0",0x2b7b02c:"cmp rax, 2",
 0x2b7b042:"call 0x2a026d0",0x2b7b075:"jne 0x2b7b0f2",
 0x2b7b08e:"je 0x2b7b0f2",0x2b7b0c3:"jne 0x2b7a6f0",
 0x2b7a6f7:"mov r15d, 1",0x2b7b132:"je 0x2b7b18d",
 0x2b7b17d:"call 0x2b41590",0x2b7b217:"jne 0x2b7b326",
 0x2b7b227:"je 0x2b7b353",0x2b684b5:"call 0x2b7a290",
 0x2b684c0:"cmp rax, 1",0x2b684c4:"jne 0x2b68695",
 0x2b684ca:"mov byte ptr [rbp], 3",0x2b684d8:"jne 0x2b686d3",
 0x2b686d3:"mov al, 4",0x2b686d5:"jmp 0x2b68bc6",
 0x2b68bc6:"mov byte ptr [rbx + 0x1ee], al",
 0x2b68be9:"je 0x2b68bfd",0x2b68bf0:"mov qword ptr [rax + 0xa0], 3",
 0x2b68c02:"mov qword ptr [rax + 0xa0], 2",
 0x2cc52d0:"je 0x2cc73c3",0x2cc5316:"call 0x2c870b0",
 0x2cc531b:"cmp r14d, 2",0x2cc536d:"call 0x2cd4190",
 0x2c870bb:"call 0x2ca4090",0x2ca415d:"call 0x2ca5820",
 0x2ca41b4:"call 0x2c9d280",0x2b68518:"je 0x2b686da",
 0x2b68690:"jmp 0x2b68b13",0x2b68b1a:"call 0x2ab9750",
 0x2b686e1:"movzx esi, byte ptr [rbx + 0x1e8]",
 0x2b686f2:"mov edi, 0xee6b2800",0x2b686f7:"mov edx, 0x3e8",
 0x2b68784:"mov qword ptr [rbx + 0x248], rdx",0x2b687a7:"call 0x2b788e0",
 0x2b7892b:"mov rax, qword ptr [rbx + 0x20]",
 0x2b7903f:"cmp qword ptr [rbx + 0x28], r14",0x2b79043:"jae 0x2b791c6"
}
controls(ops,pins,[(a,-1) for a in pins])

def imm(a):
    return ops[a].operands[-1].imm


def rip(a):
    return a+ops[a].size+ops[a].disp


for a,i,dest in [(0x2b67eca,4,0x2b67f7f),(0x2b67f94,3,0x2b684ab),
                 (0x2ca40aa,4-3,0x2ca414d),(0x2b78914,0,0x2b78924)]:
    table=rip(a)
    entry=table+i*4
    assert table+struct.unpack_from("<i",image,entry)[0]==dest
    print(hex(table),i,image[entry:entry+4].hex(),hex(dest))
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,sym in [(0x2b7b086,"5ce94c0"),(0x2b68be1,"5ce94c0"),
              (0x5ce953e,"5cf2d30"),(0x5ce9595,"5cf2d30"),
              (0x2ca4177,"635de30"),(0x2b79ace,"477f8c0")]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a),row)
addr=rip(0x2b68700)
print(hex(addr),image[addr:addr+imm(0x2b68747)])
assert ops[0x2b68784].disp-ops[0x2b68792].disp==ops[0x2b7892b].disp
assert ops[0x2b7892f].disp==ops[0x2b7903f].disp==ops[0x2b79abd].disp
assert ops[0x2b686fc].mnemonic=="cmovne"
assert ops[0x2b68bf0].disp==ops[0x2cc52c4].disp-ops[0x2cc52af].disp
assert imm(0x2b68bf0)==imm(0x2cc52cc)
assert imm(0x2b68c02)==imm(0x2cc531b)
assert imm(0x2b7a6f7)==imm(0x2b684c0)
assert ops[0x2ca414d].disp+imm(0x2c870b7)==0x548
assert ops[0x2ca41ad].disp+imm(0x2c870b7)==ops[0x2b686da].disp
expected=bytearray()
counts={}
for mode in range(256):
    limit=imm(0x2b686f2 if mode else 0x2b686f7)
    for second in (0,1,255):
        for tag,count in [(0,8),(2,0),(0,0),(1,0)]:
            for chunk in [False,True]:
                for outer in [False,True]:
                    trace=b"W"
                    if tag==imm(0x2b7b02c):
                        trace+=b"C"
                        if not chunk:
                            trace+=b"O"
                            result=imm(0x2b68c02 if outer else 0x2b68bf0)
                            trace+=b"P" if result==imm(0x2cc52cc) else b"XE"
                        else:
                            trace+=b"XR"
                    elif tag==0 and count==8:
                        lengths=[0,999,1000,1001,3999999999,4000000000,4000000001,2**32-1]
                        trace+=b"S"+struct.pack("<Q",limit)+bytes(limit>=x for x in lengths)
                    else:
                        trace+=b"XR"
                    counts[trace]=counts.get(trace,0)+1
                    expected.extend(trace)
for trace,n in counts.items():
    print(trace.hex(),n)
def build(mode):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo","rustc","--quiet","--locked","--offline",
                        "--manifest-path",src/"Cargo.toml","--target-dir",tmp]
                       + (["--release"] if mode == "release" else [])+
                       ["--","--emit=obj"],check=True)
        out = Path(tmp)/mode
        probe = Path(tmp)/"probe"
        subprocess.run(["rustc","--edition=2021",here/"probe.rs","--extern",
                        f"node115_peer_queue={out}/libnode115_peer_queue.rlib",
                        "-L",f"dependency={out}/deps","-o",probe],check=True)
        data = subprocess.check_output([probe])
        assert data == expected
        print(mode,sum(counts.values()),sha256(data).hexdigest())
build("debug")
build("release")
