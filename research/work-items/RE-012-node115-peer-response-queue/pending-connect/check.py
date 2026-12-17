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
for name in ["Cargo.lock","attempt.rs","connect.rs","connect/registration.rs",
             "connect/registration/completion.rs","connect/registration/completion/pending.rs",
             "connect/registration/completion/greeting.rs"]:
    print(name,sha256((src/name).read_bytes()).hexdigest())
for bounds in [(0x2b67e50,0x2b69279),(0x2cc1120,0x2cc971b),(0x2c870b0,0x2c8712c),
               (0x2ca4090,0x2ca427d),(0x2caaf60,0x2cab071),(0x26ead80,0x26eae15),
               (0x2a00a30,0x2a00bb0),(0x2b782e0,0x2b788de),(0x2b13800,0x2b13a23)]:
    frame(*bounds)
ops=decode([(0x2b68089,0x2b680b1),(0x2b68bc4,0x2b68c1f),
            (0x2cc52a8,0x2cc5321),(0x2c870b0,0x2c870c0),
            (0x2ca4090,0x2ca40d0),(0x2caaf60,0x2cab002),
            (0x26ead80,0x26eade5),(0x2a00a30,0x2a00a70),
            (0x2b783be,0x2b783cc),(0x2b138ba,0x2b13963)])
pins={
0x2b6809e:"call 0x2b782e0",0x2b680ab:"je 0x2b68bc4",0x2b68bc4:"mov al, 3",
0x2b68bc6:"mov byte ptr [rbx + 0x1ee], al",0x2b68be9:"je 0x2b68bfd",
0x2b68bf0:"mov qword ptr [rax + 0xa0], 3",0x2b68c02:"mov qword ptr [rax + 0xa0], 2",
0x2cc52d0:"je 0x2cc73c3",0x2cc5316:"call 0x2c870b0",0x2cc531b:"cmp r14d, 2",
0x2c870bb:"call 0x2ca4090",0x2ca40cb:"jmp 0x2caaf60",
0x2caaf65:"cmp byte ptr [rdi + 0xe8], 3",0x2caaf79:"cmp eax, 4",
0x2caaf7c:"je 0x2caaf95",0x2caaf95:"cmp byte ptr [rbx + 0xc0], 3",
0x2caaf9e:"movzx eax, byte ptr [rbx + 0xbc]",0x2caafa8:"je 0x2caafbc",
0x2caafbc:"lea r15, [rbx + 0x90]",0x2caafc6:"call 0x26ead80",
0x2caafd4:"je 0x2caafdc",0x2caafdf:"call 0x2c9f690",
0x2caafe9:"je 0x2caaff4",0x2b783c4:"mov qword ptr [rbx + 0x68], 0",
0x26ead92:"je 0x26eaddf",0x26eada2:"mov ecx, 0x160",0x26eada7:"mov eax, 0x240",
0x26eadc3:"call 0x2a00a30",0x2a00a45:"mov edi, dword ptr [rdi + 0x40]",
0x2b138bf:"cmp al, 3",0x2b138d1:"cmp al, 2"}
controls(ops,pins,[(a,-1) for a in pins])
def imm(a): return ops[a].operands[-1].imm
def rip(a): return a+ops[a].size+ops[a].disp
assert imm(0x2c870b7)+imm(0x2ca40ba)==ops[0x2b68089].disp
assert imm(0x2c870b7)+ops[0x2ca4094].disp==ops[0x2b68bc6].disp
assert ops[0x2caafbc].disp+ops[0x26ead88].disp==ops[0x2caafcb].disp
assert imm(0x26ead88)&0xffffffff==imm(0x2caafd1)&0xffffffff
for base,i,dest in [(rip(0x2ca40aa),0,0x2ca40ba),(0x604ac4,3,0x2b68089)]:
    raw=image[base+i*4:base+i*4+4]
    print(hex(base),i,raw.hex(),hex(base+int.from_bytes(raw,'little',signed=True)))
    assert base+int.from_bytes(raw,'little',signed=True)==dest
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,sym in [(0x2b68be1,'5ce94c0'),(0x26eadd9,'close@GLIBC_2.2.5'),
              (0x2caafd6,'close@GLIBC_2.2.5'),(0x2a00a51,'epoll_ctl@GLIBC_2.3.2')]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a),row)
expected=bytearray()
counts={"cases":0}
for mode in [0,1]:
    timer=bytes([60 if mode else 5])
    for kind in range(256):
        offset=imm(0x26eada2 if kind else 0x26eada7)+ops[0x2a00a45].disp
        for fd in [-1,0,19,2**31-1]:
            absent=fd==imm(0x26ead8f)
            cleanup=(b'' if absent else struct.pack('<H',offset)+b'C')+b'R'
            saved=timer+b'P'
            expected+=timer+cleanup+b'X'+saved+cleanup+saved+timer+cleanup+b'X'
            expected+=saved+cleanup+b'E'+saved+(b'I' if absent else b'G'+bytes([mode,91,0]))
            counts["cases"]+=5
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
        print(len(data),len(expected),data[:70].hex(),expected[:70].hex())
        assert data == expected
        print(mode,sum(counts.values()),sha256(data).hexdigest())
build("debug")
build("release")
