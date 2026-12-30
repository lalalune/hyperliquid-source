"""Static #115 observations, compiler sections and independent offline probes."""
import json
import struct
import subprocess
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, image, node, span

src = Path("src/node115-peer-queue")
path = src/"connect/registration/completion/greeting.rs"
for f in (src/"Cargo.lock", path.parent.with_suffix(".rs"), path):
    print(f, sha256(f.read_bytes()).hexdigest())
start, end = 0x2cd8270, 0x2cd8368
for bounds in [(start,end),(0x232b9b0,0x232ba98),(0x27013e0,0x2701765),
               (0x2b67e50,0x2b69279),(0x2b782e0,0x2b788de),
               (0x4784d00,0x4784e17),(0x2b7a290,0x2b7b523)]:
    frame(*bounds)
ops = decode([(start,end),(0x232b9b0,0x232ba31),(0x27013e0,0x270140a),
              (0x2701486,0x27014fd),(0x2b67ee6,0x2b67ef4),
              (0x4784d5a,0x4784d6a),(0x4784da7,0x4784daf),
              (0x2b7877d,0x2b787d9),(0x2b6809e,0x2b680ed),
              (0x2b68286,0x2b682a5),(0x2b6841e,0x2b684c0),
              (0x2b7a290,0x2b7a2e5)])
pins = {
    0x2b67ee6:"movzx eax, word ptr [rbx + 0x1ef]",
    0x2b67eed:"mov word ptr [rbx + 0x1e8], ax",
    0x2b6809e:"call 0x2b782e0",0x2b680ab:"je 0x2b68bc4",
    0x2b680c0:"mov edx, 0x98",0x2b680e7:"jne 0x2b68286",
    0x2b6828d:"lea r13, [rbx + 0x148]",0x2b68294:"mov edx, 0x98",
    0x2b6841e:"lea rsi, [rbx + 0x1e8]",0x2b6846e:"call 0x27013e0",
    0x2701408:"je 0x2701486",0x2701490:"call 0x232b9b0",
    0x232b9c7:"mov edi, 3",0x232b9db:"mov qword ptr [rsp + 0x10], 3",
    0x232ba08:"call 0x2cd8270",0x232ba0d:"cmp dword ptr [rsp + 0x30], 8",
    0x2cd827d:"movzx ebp, byte ptr [rbx]",
    0x2cd828e:"mov byte ptr [rcx + rsi], bpl",
    0x2cd8299:"movzx ebx, byte ptr [rbx + 1]",
    0x2cd82a6:"mov byte ptr [rcx + rsi], bl",
    0x2cd82b5:"mov byte ptr [rcx + rsi], 0",
    0x2cd82c0:"mov qword ptr [rax], 8",
    0x27014e4:"cmp rcx, 8",0x2b68485:"movabs rax, 0x404e000000000000",
    0x2b68496:"mov qword ptr [rbx + 0x230], r13",
    0x2b684b5:"call 0x2b7a290",0x2b7a2d2:"mov r13, qword ptr [rbx + 0x20]",
    **{a:"call 0x231e050" for a in (0x2cd82ec,0x2cd8317,0x2cd8350)}
}
controls(ops,pins,[(a,-1) for a in pins])

def imm(a):
    return ops[a].operands[-1].imm


def rip(a):
    return a + ops[a].size + ops[a].disp


rows = subprocess.check_output(["readelf","-rW",node],text=True).splitlines()
for a,sym in [(0x2b7877d,"4784d00"),(0x2b787cb,"memcpy@GLIBC_2.14"),
              (0x2b680c8,"memcpy@GLIBC_2.14"),(0x2b6829f,"memcpy@GLIBC_2.14")]:
    row, = [r for r in rows if r.startswith(f"{rip(a):016x} ")]
    assert sym in row.split()
    print(hex(a),row)
label = rip(0x2b68425)
print(hex(label), image[label:label+imm(0x2b6845c)])
table = rip(0x2b7a2b2)
assert table + struct.unpack_from("<i", image, table)[0] == 0x2b7a2ca
print(hex(table),image[table:table+4].hex())
assert ops[0x2b68496].disp-ops[0x2b684ab].disp == ops[0x2b7a2ca].disp
assert ops[0x2b6849d].disp-ops[0x2b684ab].disp == ops[0x2b7a2ce].disp
expected = bytearray()
for pair in range(65536):
    flags = pair.to_bytes(2,"little")
    payload = bytes([flags[ops[a].disp] for a in (0x2cd827d,0x2cd8299)]+[imm(0x2cd82b5)])
    expected += payload + struct.pack("<Q",imm(0x2b68485))
    expected += (struct.pack("<QB",imm(0x2cd82c0),0xa5)+payload)*4
print("first and last",expected[:59].hex(), expected[-59:].hex())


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
        print(mode,65536,4*65536,sha256(data).hexdigest())
        if mode == "debug":
            return
        obj, = (out/"deps").glob("node115_peer_queue-*.o")
        symbol, = [l.split() for l in subprocess.check_output(
            ["nm","-S",obj],text=True).splitlines() if "greeting6append17" in l and " T " in l]
        section = ".text."+symbol[-1]
        raw = out/"body"
        subprocess.run(["objcopy","--dump-section",f"{section}={raw}",obj,out/"copy"],check=True)
        body = raw.read_bytes()
        assert len(body)==int(symbol[1],16) and int(symbol[0],16)==0
        rel = subprocess.check_output(["objdump","-r","-j",section,obj],text=True)
        return body,section,[r.split() for r in rel.splitlines() if "R_X86_64" in r]


build("debug")
body,section,rel = build("release")
assert build("release")== (body,section,rel)
target = span(start,end)
print("target",target.hex())
record = dict(target_sha256=sha256(image).hexdigest(),address=hex(start),size=len(target),
              target_body_sha256=sha256(target).hexdigest(),source=str(path),
              source_sha256=sha256(path.read_bytes()).hexdigest(),section=section,
              offset=0,compiler_size=len(body),compiler_sha256=sha256(body).hexdigest(),
              label="peer queue greeting serializer",dependency=False,
              relocations=rel,raw_equal=body==target,
              comparison_mode="extent-mismatch",compiler_file="compiler.hex")
assert len(body)!=len(target) and len(rel)==3
for name,value in [("compiler.hex",body.hex()),("body.json",json.dumps(record,indent=2))]:
    if "--save" in sys.argv:
        (here/name).write_text(value+"\n", encoding="utf-8")
    assert (here/name).read_text(encoding="utf-8")==value+"\n"
print(json.dumps(record,sort_keys=True))
