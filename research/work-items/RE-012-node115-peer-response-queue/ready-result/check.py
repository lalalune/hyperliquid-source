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
from check import span,decoder
for pair in [(0x2b67e50,0x2b69279),(0x2b788e0,0x2b79e2e),(0x26fe940,0x26ff205),
             (0x2b7a0b0,0x2b7a140)]:
    frame(*pair)
ops=decode([(0x2b67ee6,0x2b67ef4),(0x2b686da,0x2b68991),(0x2b68bb8,0x2b68bcc),
            (0x2b68c1f,0x2b68c60),(0x2b788f6,0x2b78924),(0x2b78c47,0x2b78c83),
            (0x2b78f09,0x2b78f25),(0x2b79033,0x2b79049),(0x2b79aa3,0x2b79b6b),
            (0x26fe940,0x26fe979),(0x26fea3c,0x26fea69),(0x2b7a0b0,0x2b7a0e4)])
pins={
    0x2b67ee6: "movzx eax, word ptr [rbx + 0x1ef]",
    0x2b67eed: "mov word ptr [rbx + 0x1e8], ax",
    0x2b686e1: "movzx esi, byte ptr [rbx + 0x1e8]",
    0x2b686fc: "cmovne rdx, rdi",
    0x2b68700: "lea rdi, [rip - 0x256317d]",
    0x2b68747: "mov r8d, 0x19",
    0x2b6874d: "mov qword ptr [rbx + 0x220], rdx",
    0x2b68754: "mov byte ptr [rbx + 0x470], sil",
    0x2b6875b: "mov qword ptr [rbx + 0x1f8], rdi",
    0x2b68762: "mov qword ptr [rbx + 0x200], r8",
    0x2b687a7: "call 0x2b788e0",
    0x2b687ac: "mov rbp, qword ptr [rsp + 0x110]",
    0x2b687c4: "je 0x2b68bb8",
    0x2b687ca: "mov r13, qword ptr [rsp + 0x118]",
    0x2b687d2: "mov r14, qword ptr [rsp + 0x120]",
    0x2b687e4: "je 0x2b68848",
    0x2b687e9: "jne 0x2b687f7",
    0x2b68804: "jne 0x2b68885",
    0x2b6882d: "mov byte ptr [rax], 1",
    0x2b68843: "jmp 0x2b6897e",
    0x2b68885: "mov rcx, qword ptr [rbx + 0x220]",
    0x2b6888c: "movzx r8d, byte ptr [rbx + 0x470]",
    0x2b68894: "mov r9, qword ptr [rbx + 0x1f8]",
    0x2b6889b: "mov rax, qword ptr [rbx + 0x200]",
    0x2b688a2: "mov qword ptr [rsp], rax",
    0x2b688ae: "mov rsi, r13",
    0x2b688b1: "mov rdx, r14",
    0x2b688b4: "call 0x26fe940",
    0x2b688cb: "lea r12, [rax + 5]",
    0x2b688d2: "jne 0x2b68901",
    0x2b688df: "movups xmm1, xmmword ptr [rax + 0x10]",
    0x2b688f2: "call 0x2b7a0b0",
    0x2b688fd: "jne 0x2b68929",
    0x2b688ff: "jmp 0x2b68937",
    0x2b68919: "mov edx, 0x90",
    0x2b68927: "je 0x2b68937",
    0x2b68929: "mov rdi, r13",
    0x2b6892c: "mov rsi, rbp",
    0x2b68931: "call qword ptr [rip + 0x3976b69]",
    0x2b6895d: "mov byte ptr [rax], 1",
    0x2b68975: "jne 0x2b68c1f",
    0x2b6897b: "mov r13, r14",
    0x2b68c27: "mov qword ptr [rsp + 0x110], r15",
    0x2b68c2f: "mov qword ptr [rsp + 0x118], r14",
    0x2b68c47: "mov edx, 0x90",
    0x2b78c65: "mov al, 4",
    0x2b78f1e: "mov al, 3",
    0x2b79b2e: "mov al, 5",
    0x2b79b46: "mov qword ptr [rsp + 0x1a0], r12",
    0x2b79b5b: "mov qword ptr [rax], rcx",
    0x2b79b5e: "mov qword ptr [rax + 8], rbp",
    0x2b79b62: "mov qword ptr [rax + 0x10], r15",
    0x2b79b66: "mov al, 1",
    0x2b79b68: "mov byte ptr [rbx + 0x48], al",
    0x26fe973: "je 0x26fea01",
    0x26fea3c: "movabs rax, 0x8000000000000005",
    0x2b7a0d7: "call 0x2b41590",
}
controls(ops,pins,[(a,0 if a==0x2b688a2 else -1) for a in pins])
def imm(a): return ops[a].operands[-1].imm % (1<<64)
def rip(a): return a+ops[a].size+ops[a].disp
# A single normal return and three pending jumps to its tag store.
body=list(decoder.disasm(span(0x2b788e0,0x2b79e2e),0x2b788e0))
assert body[-1].address+body[-1].size==0x2b79e2e
assert [i.address for i in body if i.mnemonic=="ret"]==[0x2b79b7c]
edges=[i.address for i in body if i.mnemonic.startswith("j") and i.op_str=="0x2b79b68"]
assert edges==[0x2b78c67,0x2b78f20,0x2b79b30]
print("direct tag jumps",list(map(hex,edges)))
error=imm(0x2b687f7)
assert error==imm(0x2b788fe)==imm(0x2b687b4)==imm(0x2b688c1)==1<<63
assert error+ops[0x2b688cb].disp==imm(0x26fea3c)
for addr in (0x2b78c50,0x2b78f09,0x2b79b19):
    assert imm(addr)==error and ops[addr+10].mnemonic=="inc"
assert ops[0x2b687be].mnemonic=="inc"
for store,load in [(0x2b6874d,0x2b68885),(0x2b68754,0x2b6888c),
                   (0x2b6875b,0x2b68894),(0x2b68762,0x2b6889b)]:
    assert ops[store].disp==ops[load].disp
label=image[rip(0x2b68700):rip(0x2b68700)+imm(0x2b68747)]
print(hex(rip(0x2b68700)),label.hex())
assert label==b"abci_stream recv greeting"
rows=subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,symbol in [(0x2b68931,"635de30"),(0x2b6891e,"memcpy@GLIBC_2.14"),
                 (0x2b68c4c,"memcpy@GLIBC_2.14"),(0x2b68816,"memcpy@GLIBC_2.14")]:
    row,=[r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert symbol in row.split()
    print(row)
expected=bytearray()
counts={"cases":0}
for mode in [0,1,2,255]:
    limit=imm(0x2b686f2 if mode else 0x2b686f7)
    for capacity,length in [(0,0),(9,0),(9,3),(1000,1000)]:
        for resume in [False,True]:
            for result in [error,error+5,0]:
                expected+=bytes([0,0,0,3,0,mode,91,0])
                if resume:
                    expected+=bytes(imm(a) for a in (0x2b79b2e,0x2b68bbd,0x2b68bc0))
                if result==error:
                    expected+=bytes([23])
                else:
                    expected+=struct.pack("<QB",limit,mode)+label+bytes([165])*length
                    failed=result==imm(0x26fea3c)
                    if failed: expected+=bytes([42])*(ops[0x2b688df].disp+16)
                    if capacity: expected+=b"F"
                    expected+=bytes([81]) if failed else bytes([57])*(16+imm(0x2b68c47))
                expected+=bytes([19])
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
