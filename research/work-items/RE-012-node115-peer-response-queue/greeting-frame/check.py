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
for f in (src/"Cargo.toml",src/"Cargo.lock",src/"tests/greeting.rs",
          src/"connect/registration/completion/greeting.rs",
          src.parent/"node115-owned-frame-send/lib.rs",src.parent/"node115-write-progress/src/lib.rs",
          src.parent/"node115-tcp-frame-plan/lib.rs"):
    print(f,sha256(f.read_bytes()).hexdigest())
for bounds in [(0x2b67e50,0x2b69279),(0x2b7a290,0x2b7b523),
               (0x2cd8270,0x2cd8368),(0x15ed960,0x15edb81)]:
    frame(*bounds)
ops = decode([(0x2cd827a,0x2cd82c7),(0x2b68473,0x2b684ba),
              (0x2b7a2ca,0x2b7a34f),(0x2b7a4b2,0x2b7a4c4),
              (0x2b7a6a9,0x2b7a6be),(0x2b7a702,0x2b7a7d5),
              (0x2b7b22d,0x2b7b2fc),(0x2b7ab7b,0x2b7ab89),
              (0x2b7ac2f,0x2b7accc),(0x2b7af1c,0x2b7afdf)])
pins = {
    0x2b6847a:"mov qword ptr [rbx + 0x220], 0",
    0x2b68485:"movabs rax, 0x404e000000000000",
    0x2b684b5:"call 0x2b7a290",0x2b7a2de:"cmp r13, 0x401",
    0x2b7a2fb:"and sil, dl",0x2b7a33d:"mov qword ptr [rbx + 0x58], rcx",
    0x2b7a349:"je 0x2b7a4b2",0x2b7a4bc:"xor r15d, r15d",
    0x2b7a4bf:"jmp 0x2b7a6a9",0x2b7a6bc:"je 0x2b7a702",
    0x2b7a702:"lea r14, [r13 + 5]",0x2b7a730:"mov dword ptr [rax], r13d",
    0x2b7a758:"mov byte ptr [rax + 4], r15b",0x2b7a783:"mov r12d, 5",
    0x2b7a7ca:"mov qword ptr [rbx + 0xa8], 0x3d0900",
    0x2b7b291:"cmp byte ptr [rbx + 0x58], 0",0x2b7b295:"jne 0x2b7b29f",
    0x2b7b2f4:"movsd qword ptr [rbx + 0x160], xmm0",
    0x2b7ab81:"movsd qword ptr [rbx + 0x2e8], xmm4",
    0x2b7ac2f:"movsd qword ptr [rbx + 0x2f0], xmm4",
    0x2b7ac6c:"movsd xmm0, qword ptr [rbx + 0x2f0]",
    0x2b7ac8c:"call 0x5c842e0",0x2b7aca2:"jne 0x2b7ad3b",
    0x2b7acae:"cmp r12d, 0x3b9aca00",0x2b7afda:"call 0x5cdfc90"
}
controls(ops,pins,[(a,-1) for a in pins])
assert ops[0x2b7a72d].mnemonic=="bswap"
def rip(a):
    return a+ops[a].size+ops[a].disp


rows = subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,sym in [(0x2b7a79e,"memcpy@GLIBC_2.14"),(0x2b7ac74,"15ed960")]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a),row)
literal=rip(0x2b7b297)
selected,=struct.unpack_from("<d",image,literal)
assert selected==20 and literal==0x459b70
print(hex(literal),image[literal:literal+8].hex(),selected)
scale=ops[0x2b7acae].operands[-1].imm
at=(12+int(selected))*scale+999999999
expected=bytearray()
for n in range(65536):
    pair=n.to_bytes(2,"big")
    payload=bytes([pair[ops[a].disp] for a in (0x2cd827d,0x2cd8299)]+[ops[0x2cd82b5].operands[-1].imm])
    assert len(payload)<ops[0x2b7a2de].operands[-1].imm
    wire=len(payload).to_bytes(ops[0x2b7a758].disp,"big")+bytes(1)+payload
    assert len(wire)<ops[0x2b7a7ca].operands[-1].imm
    expected+=len(wire).to_bytes(8,"little")+at.to_bytes(16,"little")+wire
print("first last",expected[:32].hex(),expected[-32:].hex())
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
        print(mode,65536,sha256(data).hexdigest())
build("debug")
build("release")
