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
for path in [src/"Cargo.lock",src/"connect/registration/deadline/receive/header.rs",
             Path("src/net-utils/Cargo.lock"),Path("src/net-utils/src/tcp/asynchronous.rs")]:
    print(path,sha256(path.read_bytes()).hexdigest())
frame(0x2b780d0,0x2b782d5)
frame(0x2b788e0,0x2b79e2e)
frame(0x2b67e50,0x2b69279)
ops=decode([(0x2b780d0,0x2b782d5),(0x2b78eb3,0x2b78ed4),(0x2b686ef,0x2b68700),
            (0x2b79038,0x2b79049),(0x2b791c6,0x2b791ce)])
pins={
0x2b78ec4:"call 0x2b780d0",
0x2b78112:"mov qword ptr [rbx + 0x10], 5",
0x2b78122:"mov ecx, 5",
0x2b78150:"lock add qword ptr [rsi + 0x10], rcx",
0x2b78171:"mov rcx, qword ptr [rbx + 0x28]",
0x2b78175:"mov rax, qword ptr [rbx + 0x30]",
0x2b78183:"sub rbp, rax",
0x2b7818c:"je 0x2b781f2",
0x2b78198:"call 0x5cdfa50",
0x2b7819f:"jne 0x2b78216",
0x2b781a4:"jne 0x2b781d9",
0x2b781bd:"jne 0x2b78180",
0x2b781dc:"call 0x2a026d0",
0x2b7820b:"mov al, 3",
0x2b78216:"mov byte ptr [r13], 3",
0x2b78228:"bswap ecx",
0x2b7822a:"movzx eax, byte ptr [rbx + 0x54]",
0x2b79043:"jae 0x2b791c6",
0x2b791c6:"cmp bpl, 1",
}
controls(ops,pins,[(a,-1) for a in (0x2b78ec4,0x2b78112,0x2b78122,0x2b78171,
    0x2b78175,0x2b7818c,0x2b7819f,0x2b781a4,0x2b781bd,0x2b7820b,0x2b78216,
    0x2b7822a,0x2b79043,0x2b791c6)])
def rip(a):return a+ops[a].size+ops[a].disp
def imm(a):return ops[a].operands[-1].imm
for loc,resume in [(0x2b780e8,0x2b78129),(0x2b78131,0x2b78171)]:
    base=rip(loc)
    entries=[base+x for x in struct.unpack_from("<4i",image,base)]
    assert entries[3]==resume and all(x in ops for x in entries)
    print(hex(base),[hex(x) for x in entries])
eof=image[rip(0x2b781bf):rip(0x2b781bf)+imm(0x2b781c6)]
assert eof==b"early eof"
print(hex(rip(0x2b781bf)),eof)
size=imm(0x2b78122)
def trace(raw,limit,mask,case):
    events=bytearray()
    wakes=0
    for pos in range(size):
        request=48+size-pos
        events.append(request)
        if mask>>pos&1:
            wakes+=1
            events+=b"I"
            if case==11:
                events+=b"T"
                break
            events+=b"O"
            if case in (12,13):
                events+=b"SX" if case==12 else b"S"
                break
            events.append(request)
        if case==pos+1 or case==pos+6:
            events+=b"EF" if case<=5 else b"ER"
            break
    else:
        length=int.from_bytes(raw[:4],"big")
        marker=raw[4]==imm(0x2b791c6)
        events+=b"E"+(b"L" if length>limit else b"Y" if marker else b"N")+raw[:4]
    return events+bytes([size,wakes])
rows=[trace(bytes.fromhex(raw),imm(a),mask,case)
      for a in (0x2b686f7,0x2b686f2)
      for raw in ("0000000001","000003e802","000003e901","ee6b280001","ee6b2801ff")
      for mask in range(1<<size) for case in range(14)]
expected=b"".join(rows)
for i in [0,1,6,14,25,26,27,434]:
    print(i,rows[i].hex())
def verify(path):
    for mode in ("debug","release"):
        actual=(path/(mode+".bin")).read_bytes()
        assert actual==expected
        print(mode,len(rows),len(actual),sha256(actual).hexdigest())
if len(sys.argv)==2:
    verify(Path(sys.argv[1]))
else:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["bash",here/"build.sh",tmp],check=True)
        verify(Path(tmp))
