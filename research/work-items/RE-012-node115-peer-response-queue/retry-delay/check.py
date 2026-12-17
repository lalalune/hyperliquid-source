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
frame(0x2a90a50,0x2a90e0b)
frame(0x2ca4090,0x2ca427d)
ops=decode([(0x2b67ec3,0x2b67f0d),(0x2b6804e,0x2b680b1),
            (0x2b68b13,0x2b68bb8),(0x2b68bc6,0x2b68c1f),
            (0x2a90a50,0x2a90b3e),(0x2a90bb5,0x2a90c33),(0x2a90c45,0x2a90d47),
            (0x2ca4090,0x2ca40ba),(0x2ca4107,0x2ca414d),(0x2ca41c8,0x2ca41ed)])
pins={
0x2b67efa:"mov dword ptr [rbx + 0x1e4], eax",
0x2b67f07:"mov byte ptr [rbx + 0x1ea], cl",
0x2b68b26:"movabs rax, 0x4000000000000000",
0x2b68b30:"mov qword ptr [rbx + 0x1f8], rax",
0x2b68b37:"mov byte ptr [rbx + 0x288], 0",
0x2b68b4b:"call 0x2a90a50",0x2b68b52:"jne 0x2b68bb4",
0x2b68b54:"cmp byte ptr [rbx + 0x288], 3",0x2b68b5b:"jne 0x2b68ba2",
0x2b68ba2:"movzx ecx, byte ptr [rbx + 0x1ea]",
0x2b68ba9:"mov eax, dword ptr [rbx + 0x1e4]",
0x2b68baf:"jmp 0x2b6804e",0x2b68082:"mov byte ptr [rbx + 0x2e0], 0",
0x2b6809e:"call 0x2b782e0",0x2b68bb4:"mov al, 6",
0x2b68bc6:"mov byte ptr [rbx + 0x1ee], al",0x2b68be9:"je 0x2b68bfd",
0x2a90a8f:"jne 0x2a90ad5",0x2a90b3c:"jae 0x2a90bb5",
0x2a90ce7:"mov r15b, 3",0x2a90cec:"jne 0x2a90d2a",
0x2a90d20:"mov r15b, 1",0x2a90d23:"call 0x2abc7e0",
0x2a90d2e:"mov byte ptr [rbx + 0x90], r15b",
0x2ca4107:"cmp byte ptr [rbx + 0x218], 3",
0x2ca4114:"cmp byte ptr [rbx + 0x210], 3",0x2ca41e8:"jmp 0x2ca0790"}
controls(ops,pins,[(a,-1) for a in pins])
for base,i,dest in [(0x604ac4,6,0x2b68b3e),(0x603368,0,0x2a90a7e),
                    (0x603368,3,0x2a90a9d),(0x603378,3,0x2a90cd7),(0x60b9c0,3,0x2ca4107)]:
    data=image[base+i*4:base+i*4+4]
    print(hex(base),i,data.hex(),hex(dest))
    assert base+int.from_bytes(data,"little",signed=True)==dest
for addr,slot in [(0x2a90c51,0x64e13a0),(0x2a90ce1,0x64e0858),(0x2b68051,0x607018)]:
    op=ops[addr]
    assert addr+op.size+op.disp==slot
port=struct.unpack_from("<H",image,0x607018)[0]
seconds,=struct.unpack("<d",ops[0x2b68b26].bytes[2:])
print(seconds,port)
assert (seconds,port)==(2,4001)
expected=bytearray()
counts={"expired":0,"reconnect":0}
for a in range(256):
    for b in [0,1,255]:
        for pending in range(4):
            for expiry in range(5):
                expected+=b"X"+struct.pack("<Q",int(seconds))
                pair=bytes([a,b])
                wait=b"TO"+struct.pack("<qI",(60 if a else 5)-2,999999999)
                expected+=(wait+b"P")*min(pending,expiry)
                if expiry<pending:
                    expected+=wait+b"DE"
                    counts["expired"]+=1
                else:
                    expected+=b"TDS\x02\0"+struct.pack(">H",port)+bytes([203,a,b,19])+bytes(8)+pair
                    counts["reconnect"]+=1
print(counts,expected[:32].hex())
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
