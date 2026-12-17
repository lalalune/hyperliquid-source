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
for name in ["Cargo.lock","attempt.rs","connect.rs","connect/registration/deadline.rs",
             "connect/registration/deadline/retry.rs"]:
    print(name,sha256((src/name).read_bytes()).hexdigest())
frame(0x2b67e50,0x2b69279)
for name in ["connect/registration/completion.rs","connect/registration/completion/greeting.rs"]:
    print(name,sha256((src/name).read_bytes()).hexdigest())
frame(0x2b782e0,0x2b788de)
frame(0x5c700a0,0x5c701a9)
frame(0x2a026d0,0x2a02734)
ops=decode([(0x2b78407,0x2b78447),(0x2b7856d,0x2b7859f),
            (0x2b78642,0x2b786ef),(0x2b787ae,0x2b78807),
            (0x2b6809e,0x2b68286),(0x2b68b26,0x2b68b50),
            (0x5c700a0,0x5c70129),(0x2a026d0,0x2a02734)])
pins={
0x2b7864f:"cmp r15, 3",0x2b78653:"je 0x2b787eb",
0x2b78694:"cmp r15d, 2",0x2b78698:"je 0x2b7856d",
0x2b78581:"mov qword ptr [rbx + 0x68], r13",0x2b78599:"je 0x2b78411",
0x2b7841c:"jne 0x2b78438",0x2b78425:"mov edx, 0x20",0x2b7842a:"mov edi, 0x14",
0x2b78442:"jmp 0x2b786b6",0x2b786dc:"call 0x2a026d0",
0x2b786e4:"mov r15d, 2",0x2b786ea:"jmp 0x2b787ae",
0x2b787b6:"mov qword ptr [rdi + 8], r14",0x2b787d1:"mov al, 1",
0x2b787fc:"mov qword ptr [rax], 3",0x2b680ab:"je 0x2b68bc4",
0x2b680c0:"mov edx, 0x98",0x2b680e3:"cmp dword ptr [r14], 2",
0x2b680e7:"jne 0x2b68286",0x2b680ed:"mov rax, qword ptr [rbx + 0xb8]",
0x2b6818f:"lea rax, [rbx + 0x70]",0x2b681aa:"lea rax, [rsp + 0x18]",
0x2b68277:"mov rdi, qword ptr [rsp + 0x18]",0x2b68281:"jmp 0x2b68b26",
0x5c70119:"mov byte ptr [rax + 0x10], r14b",0x5c7011d:"inc rax",
0x2a0270e:"call 0x2a02200"}
controls(ops,pins,[(a,-1) for a in pins])
def rip(a):
    return a+ops[a].size+ops[a].disp
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,sym in [(0x2b7842f,"5c700a0"),(0x5c700d7,"memcpy@GLIBC_2.14"),
              (0x2b680c8,"memcpy@GLIBC_2.14"),(0x2b6819b,"16883a0"),
              (0x2b681b7,"1457050"),(0x2b68245,"5c9b830")]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a),row)
assert rip(0x2b7841e)==0x457be0 and rip(0x2b681c6)==0x444076
kind=ops[0x2b7842a].operands[-1].imm
size=ops[0x2b78425].operands[-1].imm
message=image[0x457be0:0x457be0+size]
print(kind,message,image[0x444076:0x444076+54])
assert message==b"could not resolve to any address"
delay,=struct.unpack("<d",ops[0x2b68b26].bytes[2:])
port=struct.pack(">H",struct.unpack_from("<H",image,0x607018)[0])
expected=bytearray()
counts={"recovered":0}
for mode in range(256):
    addr=bytes([192,0,2,mode])
    tail=addr+port+b"D"+struct.pack("<Q",int(delay))+b"\x02\0"+port+addr+bytes(8)
    for error in [0,1,2,0x6f00000002,2**64-1]:
        expected+=b"ECR"+(b"W"+struct.pack("<Q",error) if error else bytes([kind])+message)+tail
        expected+=b"GECRW"+struct.pack("<Q",(111<<32)|2)+tail
        expected+=b"G"+bytes([mode,91,0])+struct.pack("<q",60 if mode else 5)
        counts["recovered"]+=1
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
